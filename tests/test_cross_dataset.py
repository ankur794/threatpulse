"""Tests for CIC-IDS2017 loader and cross-dataset feature/label alignment."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
import pandas as pd
import pytest
import shutil

from src.data_pipeline.cic_loader import (
    load_cic_raw, load_cic_sample, cic_available, cic_train_test_split,
)
from src.data_pipeline.feature_alignment import (
    SHARED_FEATURE_NAMES, MULTI_CLASS_NAMES,
    align_unsw, align_cic,
    map_labels_binary, map_labels_multi,
    prepare_aligned_features,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def _setup_cic_dir(tmp_path: Path) -> Path:
    """Copy CIC fixture CSV into the expected directory structure."""
    cic_dir = tmp_path / "cic_ids2017"
    cic_dir.mkdir()
    shutil.copy(FIXTURES_DIR / "cic_sample.csv", cic_dir / "test_data.csv")
    return cic_dir


class TestCICLoader:
    """Tests for the CIC-IDS2017 data loader."""

    def test_column_whitespace_stripping(self, tmp_path):
        """Column names like ' Label' should be stripped to 'Label'."""
        cic_dir = _setup_cic_dir(tmp_path)
        from config import settings as settings_mod
        original = settings_mod.settings.data.raw_dir
        settings_mod.settings.data.raw_dir = tmp_path
        try:
            df = load_cic_raw()
            # No column should have leading/trailing whitespace
            for col in df.columns:
                assert col == col.strip(), f"Column '{col}' has whitespace"
            assert "Label" in df.columns
        finally:
            settings_mod.settings.data.raw_dir = original

    def test_label_whitespace_stripping(self, tmp_path):
        """Label values should have whitespace stripped."""
        cic_dir = _setup_cic_dir(tmp_path)
        from config import settings as settings_mod
        original = settings_mod.settings.data.raw_dir
        settings_mod.settings.data.raw_dir = tmp_path
        try:
            df = load_cic_raw()
            for label in df["Label"].unique():
                assert label == label.strip(), f"Label '{label}' has whitespace"
        finally:
            settings_mod.settings.data.raw_dir = original

    def test_inf_nan_rows_dropped(self, tmp_path):
        """Rows with Inf or NaN in numeric columns should be dropped."""
        cic_dir = _setup_cic_dir(tmp_path)
        from config import settings as settings_mod
        original = settings_mod.settings.data.raw_dir
        settings_mod.settings.data.raw_dir = tmp_path
        try:
            df = load_cic_raw()
            numeric_cols = df.select_dtypes(include=[np.number]).columns
            assert not np.isinf(df[numeric_cols].values).any()
            assert not df[numeric_cols].isna().any().any()
        finally:
            settings_mod.settings.data.raw_dir = original

    def test_duplicate_removal(self, tmp_path):
        """Exact duplicate rows should be removed."""
        # Create a CSV with duplicate rows
        cic_dir = tmp_path / "cic_ids2017"
        cic_dir.mkdir()
        fixture = pd.read_csv(FIXTURES_DIR / "cic_sample.csv")
        # Duplicate first 3 rows
        doubled = pd.concat([fixture, fixture.iloc[:3]], ignore_index=True)
        doubled.to_csv(cic_dir / "test_dupes.csv", index=False)

        from config import settings as settings_mod
        original = settings_mod.settings.data.raw_dir
        settings_mod.settings.data.raw_dir = tmp_path
        try:
            df = load_cic_raw()
            assert len(df) == len(fixture)  # duplicates removed
        finally:
            settings_mod.settings.data.raw_dir = original

    def test_missing_directory_raises(self):
        """FileNotFoundError when CIC directory doesn't exist."""
        from config import settings as settings_mod
        original = settings_mod.settings.data.raw_dir
        settings_mod.settings.data.raw_dir = Path("/nonexistent/path")
        try:
            with pytest.raises(FileNotFoundError):
                load_cic_raw()
        finally:
            settings_mod.settings.data.raw_dir = original

    def test_cic_available_false_on_empty(self, tmp_path):
        """cic_available() returns False when directory has no CSVs."""
        cic_dir = tmp_path / "cic_ids2017"
        cic_dir.mkdir()
        from config import settings as settings_mod
        original = settings_mod.settings.data.raw_dir
        settings_mod.settings.data.raw_dir = tmp_path
        try:
            assert cic_available() is False
        finally:
            settings_mod.settings.data.raw_dir = original


class TestFeatureAlignment:
    """Tests for cross-dataset feature alignment."""

    @pytest.fixture
    def unsw_df(self):
        """Small UNSW-NB15 DataFrame from fixture."""
        return pd.read_csv(FIXTURES_DIR / "unsw_sample.csv")

    @pytest.fixture
    def cic_df(self, tmp_path):
        """Small CIC-IDS2017 DataFrame from fixture."""
        df = pd.read_csv(FIXTURES_DIR / "cic_sample.csv")
        df.columns = df.columns.str.strip()
        return df

    def test_shared_feature_names_has_11(self):
        """SHARED_FEATURE_NAMES should have exactly 11 entries."""
        assert len(SHARED_FEATURE_NAMES) == 11

    def test_align_unsw_returns_11_columns(self, unsw_df):
        """align_unsw should return exactly 11 canonical columns."""
        result = align_unsw(unsw_df)
        assert list(result.columns) == SHARED_FEATURE_NAMES
        assert result.shape[1] == 11

    def test_align_cic_returns_11_columns(self, cic_df):
        """align_cic should return exactly 11 canonical columns."""
        result = align_cic(cic_df)
        assert list(result.columns) == SHARED_FEATURE_NAMES
        assert result.shape[1] == 11

    def test_cic_duration_converted_to_seconds(self, cic_df):
        """CIC Flow Duration (microseconds) should be converted to seconds."""
        result = align_cic(cic_df)
        # First row: Flow Duration = 120000 us = 0.12 seconds
        assert abs(result["duration_s"].iloc[0] - 0.12) < 0.001

    def test_cic_iat_converted_to_ms(self, cic_df):
        """CIC IAT features (microseconds) should be converted to milliseconds."""
        result = align_cic(cic_df)
        # First row: Fwd IAT Mean = 20000.0 us = 20.0 ms
        assert abs(result["fwd_iat_mean_ms"].iloc[0] - 20.0) < 0.1

    def test_both_alignments_same_shape(self, unsw_df, cic_df):
        """Both alignment functions should produce the same number of columns."""
        unsw_aligned = align_unsw(unsw_df)
        cic_aligned = align_cic(cic_df)
        assert unsw_aligned.shape[1] == cic_aligned.shape[1]
        assert list(unsw_aligned.columns) == list(cic_aligned.columns)


class TestLabelAlignment:
    """Tests for cross-dataset label mapping."""

    def test_binary_unsw_normal_is_0(self):
        """UNSW Normal maps to 0, attacks map to 1."""
        labels = pd.Series(["Normal", "DoS", "Exploits", "Generic", "Normal"])
        result = map_labels_binary(labels, "unsw")
        assert result.tolist() == [0, 1, 1, 1, 0]

    def test_binary_cic_benign_is_0(self):
        """CIC BENIGN maps to 0, attacks map to 1."""
        labels = pd.Series(["BENIGN", "DoS Hulk", "PortScan", "DDoS", "BENIGN"])
        result = map_labels_binary(labels, "cic")
        assert result.tolist() == [0, 1, 1, 1, 0]

    def test_multi_unsw_drops_unmapped(self):
        """UNSW classes not in both datasets (Generic, Exploits, Fuzzers, Other) become NaN."""
        labels = pd.Series(["Normal", "DoS", "Reconnaissance", "Generic", "Exploits", "Fuzzers", "Other"])
        result = map_labels_multi(labels, "unsw")
        assert result.iloc[0] == "Normal"
        assert result.iloc[1] == "DoS"
        assert result.iloc[2] == "Reconnaissance"
        assert pd.isna(result.iloc[3])  # Generic
        assert pd.isna(result.iloc[4])  # Exploits
        assert pd.isna(result.iloc[5])  # Fuzzers
        assert pd.isna(result.iloc[6])  # Other

    def test_multi_cic_drops_unmapped(self):
        """CIC classes not in both datasets (Bot, Web Attack, etc.) become NaN."""
        labels = pd.Series(["BENIGN", "DoS Hulk", "PortScan", "Bot", "Web Attack - Brute Force",
                            "FTP-Patator", "Infiltration"])
        result = map_labels_multi(labels, "cic")
        assert result.iloc[0] == "Normal"
        assert result.iloc[1] == "DoS"
        assert result.iloc[2] == "Reconnaissance"
        assert pd.isna(result.iloc[3])  # Bot
        assert pd.isna(result.iloc[4])  # Web Attack
        assert pd.isna(result.iloc[5])  # FTP-Patator
        assert pd.isna(result.iloc[6])  # Infiltration

    def test_multi_class_names_exactly_three(self):
        """Multi-class canonical names should be exactly [Normal, DoS, Reconnaissance]."""
        assert MULTI_CLASS_NAMES == ["Normal", "DoS", "Reconnaissance"]
