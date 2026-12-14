"""Tests for SHAP alert explanations and MITRE ATT&CK mapping."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
import pytest
from sklearn.preprocessing import StandardScaler, LabelEncoder

from models.threat_classifier import ThreatClassifier
from models.model_registry import ModelRegistry
from src.detection.mitre_mapping import get_mitre_mapping, MITRE_MAP
from src.data_pipeline.feature_engineering import get_feature_columns


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def trained_registry(tmp_path):
    """Train a small classifier and save all artifacts to a temp registry."""
    rng = np.random.default_rng(42)
    feature_cols = get_feature_columns()
    n_features = len(feature_cols)
    n_classes = 6
    labels = ["Benign", "BruteForce", "Botnet", "DDoS", "PortScan", "WebAttack"]

    # Generate separable synthetic data
    n_per_class = 60
    X_all, y_all = [], []
    for cls_idx in range(n_classes):
        X_cls = rng.standard_normal((n_per_class, n_features)) + cls_idx * 0.5
        X_all.append(X_cls)
        y_all.extend([labels[cls_idx]] * n_per_class)
    X = np.vstack(X_all)

    le = LabelEncoder()
    y = le.fit_transform(y_all)

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    clf = ThreatClassifier(n_classes=n_classes)
    clf.fit(X_scaled, y, feature_names=feature_cols)

    # Benign medians (from raw, unscaled data)
    benign_idx = le.transform(["Benign"])[0]
    benign_mask = y == benign_idx
    benign_medians = dict(zip(feature_cols, np.median(X[benign_mask], axis=0)))

    registry = ModelRegistry(model_dir=tmp_path)
    registry.save(clf, "threat_classifier")
    registry.save(scaler, "scaler")
    registry.save(le, "label_encoder")
    registry.save(benign_medians, "benign_medians")

    return registry, feature_cols


# ---------------------------------------------------------------------------
# TestAlertExplainer
# ---------------------------------------------------------------------------

class TestAlertExplainer:
    def test_explain_flow_returns_valid_structure(self, trained_registry):
        from src.detection.alert_explainer import AlertExplainer

        registry, feature_cols = trained_registry
        explainer = AlertExplainer(registry=registry)

        # Build a fake flow feature dict
        rng = np.random.default_rng(99)
        feature_values = {col: float(rng.standard_normal() + 2.0) for col in feature_cols}

        result = explainer.explain_flow(feature_values, "DDoS", 0.92)

        # 3 top features
        assert len(result["top_features"]) == 3
        for feat in result["top_features"]:
            assert "name" in feat
            assert "readable_name" in feat
            assert "value" in feat
            assert "value_fmt" in feat
            assert "shap_value" in feat
            assert "benign_median" in feat
            assert "benign_median_fmt" in feat
            assert "direction" in feat
            assert "category" in feat
            # All numeric values are real numbers (not NaN/None)
            assert feat["value"] is not None
            assert not np.isnan(feat["value"])
            assert feat["shap_value"] is not None
            assert not np.isnan(feat["shap_value"])
            assert feat["benign_median"] is not None
            assert not np.isnan(feat["benign_median"])
            # Formatted values are non-empty strings without scientific notation
            assert isinstance(feat["value_fmt"], str) and len(feat["value_fmt"]) > 0
            assert "e+" not in feat["value_fmt"] and "e-" not in feat["value_fmt"]

        # Summary is a non-empty string containing the class name
        assert isinstance(result["summary"], str)
        assert len(result["summary"]) > 0
        assert "DDoS" in result["summary"]

        # Full SHAP array has correct length
        assert len(result["shap_values_all"]) == len(feature_cols)

    def test_explain_flow_different_classes(self, trained_registry):
        from src.detection.alert_explainer import AlertExplainer

        registry, feature_cols = trained_registry
        explainer = AlertExplainer(registry=registry)
        rng = np.random.default_rng(7)

        for cls in ["BruteForce", "Botnet", "PortScan", "WebAttack"]:
            fv = {col: float(rng.standard_normal()) for col in feature_cols}
            result = explainer.explain_flow(fv, cls, 0.85)
            assert cls in result["summary"]
            assert len(result["top_features"]) == 3


# ---------------------------------------------------------------------------
# TestMitreMapping
# ---------------------------------------------------------------------------

class TestMitreMapping:
    # All classes from both UNSW-NB15 and synthetic
    ALL_CLASSES = [
        "Reconnaissance", "PortScan", "DoS", "DDoS", "Exploits", "WebAttack",
        "Botnet", "BruteForce", "Generic", "Fuzzers", "Other", "Normal", "Benign",
    ]

    def test_all_classes_return_valid_dict(self):
        required_keys = {"technique_id", "name", "tactic", "url"}
        for cls in self.ALL_CLASSES:
            mapping = get_mitre_mapping(cls)
            assert isinstance(mapping, dict), f"Failed for {cls}"
            assert required_keys.issubset(mapping.keys()), f"Missing keys for {cls}"

    def test_known_mappings_have_correct_ids(self):
        assert get_mitre_mapping("DoS")["technique_id"] == "T1498"
        assert get_mitre_mapping("DDoS")["technique_id"] == "T1498"
        assert get_mitre_mapping("Reconnaissance")["technique_id"] == "T1046"
        assert get_mitre_mapping("PortScan")["technique_id"] == "T1046"
        assert get_mitre_mapping("Exploits")["technique_id"] == "T1190"
        assert get_mitre_mapping("WebAttack")["technique_id"] == "T1190"
        assert get_mitre_mapping("BruteForce")["technique_id"] == "T1110"
        assert get_mitre_mapping("Botnet")["technique_id"] == "T1071"

    def test_no_mapping_classes_have_none(self):
        for cls in ["Generic", "Fuzzers", "Other", "Normal", "Benign"]:
            assert get_mitre_mapping(cls)["technique_id"] is None

    def test_unknown_class_returns_default(self):
        mapping = get_mitre_mapping("SomethingNew")
        assert mapping["technique_id"] is None
        assert "Unknown" in mapping["name"]


# ---------------------------------------------------------------------------
# TestPdfWithMitre
# ---------------------------------------------------------------------------

class TestPdfWithMitre:
    def test_full_incident_report_with_feature_columns(self):
        """Ensure the PDF report still generates valid bytes even when
        feature columns (used for SHAP) are present in the data."""
        import pandas as pd
        from src.reporting.pdf_generator import ReportGenerator

        feature_cols = get_feature_columns()
        data = {
            "predicted_label": ["DDoS", "Benign", "PortScan"],
            "severity": ["Critical", "Info", "High"],
            "risk_score": [92.0, 5.0, 78.0],
            "src_ip": ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
            "dst_ip": ["192.168.1.1", "192.168.1.2", "192.168.1.3"],
            "dst_port": [80, 443, 22],
            "classification_confidence": [0.95, 0.80, 0.88],
            "anomaly_score": [0.9, 0.1, 0.7],
            "intel_score": [0.5, 0.0, 0.3],
            "timestamp": pd.to_datetime([
                "2024-01-01 12:00:00",
                "2024-01-01 12:01:00",
                "2024-01-01 12:02:00",
            ]),
        }
        # Add feature columns with dummy values
        for col in feature_cols:
            data[col] = [1.0, 2.0, 3.0]

        df = pd.DataFrame(data)
        gen = ReportGenerator()
        result = gen.full_incident_report(df)
        assert isinstance(result, bytes)
        assert result.startswith(b"%PDF")
