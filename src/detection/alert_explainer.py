"""Per-alert SHAP explanations for analyst review.

Loads the trained classifier, scaler, and label encoder from the model registry
and uses a cached TreeExplainer to produce plain-English explanations of why a
particular flow was flagged.
"""

import numpy as np
import shap
from loguru import logger

from models.model_registry import ModelRegistry
from src.data_pipeline.feature_engineering import get_feature_columns

# Human-readable names and formatting category for the 23 feature columns.
# Categories: "bytes", "bytes_rate", "packets", "pkt_rate", "duration", "count", "ratio"
READABLE_NAMES = {
    "duration": ("Flow duration", "duration"),
    "total_fwd_packets": ("Forward packets", "packets"),
    "total_bwd_packets": ("Backward packets", "packets"),
    "total_fwd_bytes": ("Forward bytes", "bytes"),
    "total_bwd_bytes": ("Backward bytes", "bytes"),
    "fwd_packets_per_sec": ("Fwd packet rate", "pkt_rate"),
    "bwd_packets_per_sec": ("Bwd packet rate", "pkt_rate"),
    "flow_bytes_per_sec": ("Flow byte rate", "bytes_rate"),
    "flow_packets_per_sec": ("Flow packet rate", "pkt_rate"),
    "fwd_iat_mean": ("Fwd inter-arrival time", "duration"),
    "bwd_iat_mean": ("Bwd inter-arrival time", "duration"),
    "fin_flag_count": ("FIN flags", "count"),
    "syn_flag_count": ("SYN flags", "count"),
    "rst_flag_count": ("RST flags", "count"),
    "psh_flag_count": ("PSH flags", "count"),
    "ack_flag_count": ("ACK flags", "count"),
    "bytes_ratio": ("Fwd/Bwd bytes ratio", "ratio"),
    "packets_ratio": ("Fwd/Bwd packets ratio", "ratio"),
    "total_bytes": ("Total bytes", "bytes"),
    "total_packets": ("Total packets", "packets"),
    "avg_packet_size": ("Avg packet size", "bytes"),
    "flag_total": ("Total TCP flags", "count"),
    "syn_fin_ratio": ("SYN/FIN ratio", "ratio"),
}


def _fmt(value: float, category: str) -> str:
    """Format a numeric value with human-readable units (no scientific notation)."""
    if category == "bytes":
        if abs(value) >= 1_000_000:
            return f"{value / 1_000_000:,.1f} MB"
        if abs(value) >= 1_000:
            return f"{value / 1_000:,.1f} KB"
        return f"{value:,.0f} B"
    if category == "bytes_rate":
        if abs(value) >= 1_000_000:
            return f"{value / 1_000_000:,.1f} MB/s"
        if abs(value) >= 1_000:
            return f"{value / 1_000:,.1f} KB/s"
        return f"{value:,.0f} B/s"
    if category == "packets":
        return f"{value:,.0f} pkts"
    if category == "pkt_rate":
        return f"{value:,.1f} pkt/s"
    if category == "duration":
        if abs(value) < 0.001:
            return f"{value * 1_000_000:,.0f} us"
        if abs(value) < 1.0:
            return f"{value * 1_000:,.1f} ms"
        return f"{value:,.2f} s"
    if category == "count":
        return f"{value:,.0f}"
    if category == "ratio":
        return f"{value:,.2f}"
    return f"{value:,.4f}"


def _direction_word(value: float, median: float) -> str:
    """Compare a feature value to the benign median and return a word."""
    if median == 0:
        return "higher" if value > 0 else "similar"
    ratio = value / median
    if ratio > 2.0:
        return "much higher than"
    if ratio > 1.3:
        return "higher than"
    if ratio < 0.5:
        return "much lower than"
    if ratio < 0.75:
        return "lower than"
    return "similar to"


class AlertExplainer:
    """Generate SHAP-based explanations for individual detection alerts."""

    def __init__(self, registry: ModelRegistry | None = None):
        self._registry = registry or ModelRegistry()
        self._classifier = self._registry.load("threat_classifier")
        self._scaler = self._registry.load("scaler")
        self._label_encoder = self._registry.load("label_encoder")
        self._feature_cols = get_feature_columns()

        # Create SHAP TreeExplainer once (cached for reuse)
        self._explainer = shap.TreeExplainer(self._classifier.model)

        # Load benign medians (graceful fallback to zeros)
        try:
            self._benign_medians = self._registry.load("benign_medians")
        except FileNotFoundError:
            logger.warning("benign_medians not found; comparisons will use zeros")
            self._benign_medians = {col: 0.0 for col in self._feature_cols}

    def explain_flow(
        self,
        feature_values: dict,
        predicted_class: str,
        confidence: float,
    ) -> dict:
        """Explain why a single flow was classified as *predicted_class*.

        Parameters
        ----------
        feature_values : dict
            Mapping of feature column name -> raw (unscaled) value for one flow.
        predicted_class : str
            The predicted attack class label (e.g. "DDoS").
        confidence : float
            Classification confidence (0-1).

        Returns
        -------
        dict with keys:
            summary : str  - plain-English explanation
            top_features : list[dict]  - top 3 driving features
            shap_values_all : np.ndarray  - full SHAP array for this row
        """
        # Build 1-row array in feature-column order
        row = np.array([[feature_values.get(col, 0.0) for col in self._feature_cols]])

        # Scale using the saved scaler
        row_scaled = self._scaler.transform(row)

        # Get SHAP values
        shap_values = self._explainer.shap_values(row_scaled)

        # Determine class index for the predicted class
        class_idx = list(self._label_encoder.classes_).index(predicted_class)

        # Extract SHAP values for the predicted class
        # shap_values can be list-of-arrays (one per class) or 3D array
        if isinstance(shap_values, list):
            sv = np.array(shap_values[class_idx]).flatten()
        else:
            sv = np.array(shap_values[0, :, class_idx]).flatten()

        # Pick top 3 features by absolute SHAP value
        top_indices = np.argsort(np.abs(sv))[::-1][:3]

        top_features = []
        for idx in top_indices:
            col = self._feature_cols[idx]
            readable_name, category = READABLE_NAMES.get(col, (col, ""))
            raw_val = feature_values.get(col, 0.0)
            median_val = self._benign_medians.get(col, 0.0)
            direction = _direction_word(raw_val, median_val)

            top_features.append({
                "name": col,
                "readable_name": readable_name,
                "category": category,
                "value": float(raw_val),
                "value_fmt": _fmt(raw_val, category),
                "shap_value": float(sv[idx]),
                "benign_median": float(median_val),
                "benign_median_fmt": _fmt(median_val, category),
                "direction": direction,
            })

        # Build plain-English summary
        parts = []
        for feat in top_features:
            direction = feat["direction"]
            if direction == "similar to":
                parts.append(
                    f"{feat['readable_name']} is similar to normal traffic"
                )
            else:
                parts.append(
                    f"{feat['readable_name']} is {feat['value_fmt']}, "
                    f"{direction} ~{feat['benign_median_fmt']} for normal traffic"
                )

        summary = (
            f"This flow was classified as {predicted_class} "
            f"(confidence {confidence:.0%}). Key factors: "
            + "; ".join(parts)
            + "."
        )

        return {
            "summary": summary,
            "top_features": top_features,
            "shap_values_all": sv,
        }
