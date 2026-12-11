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
    compute_balanced_weights,
)
from src.data_pipeline.ingestion import detect_format, load_csv
from src.data_pipeline.unsw_loader import (
    load_unsw_split, prepare_unsw_features, UNSW_CATEGORY_MAP, UNSW_CLASS_NAMES,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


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


class TestUNSWLoader:
    """Tests for UNSW-NB15 loader using a small fixture CSV."""

    def test_load_and_map_categories(self, tmp_path, monkeypatch):
        """Test that UNSW categories are correctly mapped to 7 classes."""
        import shutil
        unsw_dir = tmp_path / "unsw_nb15"
        unsw_dir.mkdir()
        # Copy fixture as both train and test
        fixture = FIXTURES_DIR / "unsw_sample.csv"
        shutil.copy(fixture, unsw_dir / "UNSW_NB15_training-set.csv")
        shutil.copy(fixture, unsw_dir / "UNSW_NB15_testing-set.csv")

        # Patch settings to point to tmp_path
        from config import settings as settings_mod
        original_raw_dir = settings_mod.settings.data.raw_dir
        settings_mod.settings.data.raw_dir = tmp_path
        try:
            df = load_unsw_split("train")
            assert len(df) == 20
            assert "label" in df.columns
            assert "attack_cat" not in df.columns  # dropped to prevent leakage
            assert "id" not in df.columns  # dropped

            # Check that all labels are in our expected set
            labels = set(df["label"].unique())
            assert labels.issubset(set(UNSW_CLASS_NAMES))
            # Normal should be present (rows 1-3, 14-15)
            assert "Normal" in labels
        finally:
            settings_mod.settings.data.raw_dir = original_raw_dir

    def test_prepare_features_no_leakage(self, tmp_path):
        """Test that feature preparation returns correct shapes and no label columns."""
        import shutil
        unsw_dir = tmp_path / "unsw_nb15"
        unsw_dir.mkdir()
        fixture = FIXTURES_DIR / "unsw_sample.csv"
        shutil.copy(fixture, unsw_dir / "UNSW_NB15_training-set.csv")
        shutil.copy(fixture, unsw_dir / "UNSW_NB15_testing-set.csv")

        from config import settings as settings_mod
        original_raw_dir = settings_mod.settings.data.raw_dir
        settings_mod.settings.data.raw_dir = tmp_path
        try:
            df_train = load_unsw_split("train")
            df_test = load_unsw_split("test")
            X_train, X_test, feature_names, y_train, y_test = prepare_unsw_features(df_train, df_test)

            assert X_train.shape[0] == 20
            assert X_test.shape[0] == 20
            assert X_train.shape[1] == X_test.shape[1]
            assert len(feature_names) == X_train.shape[1]
            # No label-derived features
            assert "label" not in feature_names
            assert "attack_cat" not in feature_names
        finally:
            settings_mod.settings.data.raw_dir = original_raw_dir

    def test_category_map_covers_all(self):
        """All 9 UNSW attack categories + empty string are mapped."""
        expected = ["Normal", "", "Generic", "Exploits", "Fuzzers", "DoS",
                    "Reconnaissance", "Analysis", "Backdoor", "Shellcode", "Worms"]
        for cat in expected:
            assert cat in UNSW_CATEGORY_MAP, f"Missing mapping for '{cat}'"

    def test_missing_dataset_raises(self):
        """Attempting to load from non-existent path raises FileNotFoundError."""
        with pytest.raises(FileNotFoundError):
            from config import settings as settings_mod
            original_raw_dir = settings_mod.settings.data.raw_dir
            settings_mod.settings.data.raw_dir = Path("/nonexistent")
            try:
                load_unsw_split("train")
            finally:
                settings_mod.settings.data.raw_dir = original_raw_dir


class TestBalancedWeights:
    def test_weights_shape(self):
        y = np.array([0, 0, 0, 1, 1, 2])
        weights = compute_balanced_weights(y)
        assert len(weights) == len(y)
        assert all(w > 0 for w in weights)
