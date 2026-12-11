"""Tests for the data pipeline."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
import pandas as pd
import pytest

from src.data_pipeline.data_generator import generate_flows, ATTACK_PROFILES
from src.data_pipeline.preprocessing import (
    clean_infinities, remove_duplicates, clip_outliers, normalize_labels, preprocess,
)
from src.data_pipeline.feature_engineering import (
    add_derived_features, get_feature_columns, encode_labels, prepare_features,
)
from src.data_pipeline.ingestion import detect_format, load_csv


class TestDataGenerator:
    def test_generates_correct_count(self):
        df = generate_flows(n_total=100, seed=42)
        assert len(df) == 100

    def test_attack_ratio(self):
        df = generate_flows(n_total=1000, attack_ratio=0.3, seed=42)
        attacks = (df["label"] != "Benign").sum()
        assert 250 <= attacks <= 350  # Allow some variance

    def test_all_attack_types_present(self):
        df = generate_flows(n_total=5000, attack_ratio=0.5, seed=42)
        labels = set(df["label"].unique())
        assert "Benign" in labels
        assert "DDoS" in labels
        assert "PortScan" in labels

    def test_required_columns(self):
        df = generate_flows(n_total=10, seed=42)
        required = ["timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
                     "protocol", "duration", "total_fwd_packets", "label"]
        for col in required:
            assert col in df.columns, f"Missing column: {col}"

    def test_no_negative_values(self):
        df = generate_flows(n_total=100, seed=42)
        assert (df["duration"] >= 0).all()
        assert (df["total_fwd_packets"] >= 0).all()
        assert (df["total_fwd_bytes"] >= 0).all()


class TestPreprocessing:
    def test_clean_infinities(self):
        df = pd.DataFrame({"a": [1.0, np.inf, -np.inf, np.nan, 5.0]})
        result = clean_infinities(df)
        assert not np.isinf(result["a"]).any()
        assert not np.isnan(result["a"]).any()

    def test_remove_duplicates(self):
        df = pd.DataFrame({"a": [1, 1, 2, 3], "b": [4, 4, 5, 6]})
        result = remove_duplicates(df)
        assert len(result) == 3

    def test_normalize_labels(self):
        df = pd.DataFrame({"label": ["BENIGN", "ddos", "FTP-Patator", "Bot"]})
        result = normalize_labels(df)
        assert set(result["label"]) == {"Benign", "DDoS", "BruteForce", "Botnet"}

    def test_full_preprocess(self):
        df = generate_flows(n_total=100, seed=42)
        result = preprocess(df)
        assert len(result) > 0
        assert "label" in result.columns


class TestFeatureEngineering:
    def test_derived_features(self):
        df = generate_flows(n_total=50, seed=42)
        df = preprocess(df)
        result = add_derived_features(df)
        assert "total_bytes" in result.columns
        assert "bytes_ratio" in result.columns
        assert "avg_packet_size" in result.columns

    def test_encode_labels(self):
        labels = pd.Series(["Benign", "DDoS", "Benign", "PortScan"])
        encoded, le = encode_labels(labels)
        assert len(encoded) == 4
        assert len(le.classes_) == 3

    def test_prepare_features(self):
        df = generate_flows(n_total=50, seed=42)
        df = preprocess(df)
        result = prepare_features(df)
        feature_cols = get_feature_columns()
        for col in feature_cols:
            assert col in result.columns, f"Missing feature: {col}"


class TestIngestion:
    def test_detect_native_format(self):
        df = generate_flows(n_total=10, seed=42)
        fmt = detect_format(df)
        assert fmt == "native"

    def test_load_csv(self, tmp_path):
        df = generate_flows(n_total=50, seed=42)
        path = tmp_path / "test.csv"
        df.to_csv(path, index=False)
        loaded = load_csv(path)
        assert len(loaded) == 50

    def test_load_missing_file(self):
        with pytest.raises(FileNotFoundError):
            load_csv("/nonexistent/path.csv")
