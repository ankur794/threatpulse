"""Tests for ML models."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
import pytest

from models.anomaly_detector import AnomalyDetector
from models.threat_classifier import ThreatClassifier
from models.risk_scorer import RiskScorer
from models.model_registry import ModelRegistry


class TestAnomalyDetector:
    def test_fit_predict(self):
        rng = np.random.default_rng(42)
        X = rng.standard_normal((200, 10))
        detector = AnomalyDetector()
        detector.fit(X)
        preds = detector.predict(X)
        assert preds.shape == (200,)
        assert set(np.unique(preds)).issubset({0, 1})

    def test_anomaly_scores_range(self):
        rng = np.random.default_rng(42)
        X = rng.standard_normal((200, 10))
        detector = AnomalyDetector()
        detector.fit(X)
        scores = detector.anomaly_scores(X)
        assert scores.min() >= 0.0
        assert scores.max() <= 1.0

    def test_fit_predict_scores(self):
        rng = np.random.default_rng(42)
        X = rng.standard_normal((200, 10))
        detector = AnomalyDetector()
        preds, scores = detector.fit_predict_scores(X)
        assert len(preds) == 200
        assert len(scores) == 200


class TestThreatClassifier:
    def test_fit_predict(self):
        rng = np.random.default_rng(42)
        X = rng.standard_normal((300, 10))
        y = rng.integers(0, 3, 300)
        clf = ThreatClassifier(n_classes=3)
        clf.fit(X, y, feature_names=[f"f{i}" for i in range(10)])
        preds = clf.predict(X)
        assert preds.shape == (300,)

    def test_predict_proba(self):
        rng = np.random.default_rng(42)
        X = rng.standard_normal((100, 5))
        y = rng.integers(0, 3, 100)
        clf = ThreatClassifier(n_classes=3)
        clf.fit(X, y)
        proba = clf.predict_proba(X)
        assert proba.shape == (100, 3)
        np.testing.assert_allclose(proba.sum(axis=1), 1.0, atol=1e-5)

    def test_classification_confidence(self):
        rng = np.random.default_rng(42)
        X = rng.standard_normal((100, 5))
        y = rng.integers(0, 3, 100)
        clf = ThreatClassifier(n_classes=3)
        clf.fit(X, y)
        conf = clf.classification_confidence(X)
        assert conf.min() >= 0.0
        assert conf.max() <= 1.0

    def test_feature_importance(self):
        rng = np.random.default_rng(42)
        X = rng.standard_normal((100, 5))
        y = rng.integers(0, 3, 100)
        clf = ThreatClassifier(n_classes=3)
        clf.fit(X, y, feature_names=["a", "b", "c", "d", "e"])
        imp = clf.get_feature_importance()
        assert len(imp) == 5
        assert "feature" in imp.columns
        assert "importance" in imp.columns


class TestRiskScorer:
    def test_compute_score_range(self):
        scorer = RiskScorer()
        score, severity = scorer.compute_score(0.8, 0.9, 0.7, "1.2.3.4")
        assert 0 <= score <= 100
        assert severity in ["Critical", "High", "Medium", "Low", "Info"]

    def test_severity_thresholds(self):
        scorer = RiskScorer()
        # Build up frequency for the IP first
        for _ in range(20):
            scorer.update_history("1.2.3.4")
        _, sev = scorer.compute_score(1.0, 1.0, 1.0, "1.2.3.4")
        assert sev == "Critical"
        _, sev = scorer.compute_score(0.0, 0.0, 0.0, "5.6.7.8", is_attack_prediction=False)
        assert sev == "Info"

    def test_frequency_tracking(self):
        scorer = RiskScorer()
        for _ in range(10):
            scorer.update_history("1.2.3.4")
        freq = scorer.frequency_score("1.2.3.4")
        assert freq > 0

    def test_batch_score(self):
        scorer = RiskScorer()
        n = 50
        scores, severities = scorer.batch_score(
            np.random.rand(n), np.random.rand(n), np.random.rand(n),
            [f"10.0.0.{i}" for i in range(n)], np.ones(n),
        )
        assert len(scores) == n
        assert len(severities) == n


class TestModelRegistry:
    def test_save_load(self, tmp_path):
        registry = ModelRegistry(model_dir=tmp_path)
        registry.save({"test": True}, "test_model")
        loaded = registry.load("test_model")
        assert loaded == {"test": True}

    def test_exists(self, tmp_path):
        registry = ModelRegistry(model_dir=tmp_path)
        assert not registry.exists("nonexistent")
        registry.save("data", "exists_model")
        assert registry.exists("exists_model")

    def test_list_models(self, tmp_path):
        registry = ModelRegistry(model_dir=tmp_path)
        registry.save("a", "model_a")
        registry.save("b", "model_b")
        models = registry.list_models()
        assert "model_a" in models
        assert "model_b" in models
