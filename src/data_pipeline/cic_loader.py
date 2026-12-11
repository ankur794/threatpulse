"""CIC-IDS2017 dataset loader.

Loads the MachineLearningCVE CSVs from the CIC-IDS2017 dataset, cleans them,
and returns DataFrames ready for cross-dataset experiments.

Dataset: https://www.unb.ca/cic/datasets/ids-2017.html
Paper: Sharafaldin, Lashkari & Ghorbani (2018), "Toward Generating a New
       Intrusion Detection Dataset and Intrusion Traffic Characterization"
"""

import pandas as pd
import numpy as np
from pathlib import Path
from loguru import logger
from sklearn.model_selection import train_test_split

from config.settings import settings

# The 8 MachineLearningCVE CSVs from the CIC-IDS2017 dataset
CIC_CSV_FILES = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
]


def _get_cic_dir() -> Path:
    return settings.data.raw_dir / "cic_ids2017"


def cic_available() -> bool:
    """Check if any CIC-IDS2017 CSV files are present."""
    cic_dir = _get_cic_dir()
    if not cic_dir.exists():
        return False
    return any(cic_dir.glob("*.csv"))


def load_cic_raw() -> pd.DataFrame:
    """Load all CIC-IDS2017 CSVs, clean, and concatenate.

    Returns:
        Cleaned DataFrame with whitespace-stripped column names and labels,
        NaN/Inf rows dropped, and duplicates removed.

    Raises:
        FileNotFoundError: If the CIC-IDS2017 directory doesn't exist or has no CSVs.
    """
    cic_dir = _get_cic_dir()
    if not cic_dir.exists():
        raise FileNotFoundError(
            f"CIC-IDS2017 directory not found at {cic_dir}. "
            f"Download from https://www.unb.ca/cic/datasets/ids-2017.html "
            f"and place CSVs in {cic_dir}/"
        )

    csv_files = list(cic_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(
            f"No CSV files found in {cic_dir}/. "
            f"Download the MachineLearningCVE CSVs from "
            f"https://www.unb.ca/cic/datasets/ids-2017.html"
        )

    frames = []
    for path in sorted(csv_files):
        logger.info(f"Reading {path.name}")
        df = pd.read_csv(path, low_memory=False, encoding="utf-8", encoding_errors="replace")
        frames.append(df)
        logger.info(f"  {len(df)} rows")

    df = pd.concat(frames, ignore_index=True)
    logger.info(f"Concatenated {len(frames)} files: {len(df)} total rows")

    # Strip whitespace from column names (CIC CSVs have ' Label' etc.)
    df.columns = df.columns.str.strip()

    # Strip whitespace from Label values
    if "Label" in df.columns:
        df["Label"] = df["Label"].astype(str).str.strip()

    # Coerce numeric columns and drop rows with NaN/Inf
    numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
    non_numeric_cols = [c for c in df.columns if c not in numeric_cols and c != "Label"]
    for col in non_numeric_cols:
        converted = pd.to_numeric(df[col], errors="coerce")
        if converted.notna().any():
            df[col] = converted

    # Drop rows with NaN or Inf in any numeric column
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    mask_inf = np.isinf(df[numeric_cols]).any(axis=1)
    mask_nan = df[numeric_cols].isna().any(axis=1)
    n_bad = (mask_inf | mask_nan).sum()
    if n_bad > 0:
        df = df[~(mask_inf | mask_nan)].reset_index(drop=True)
        logger.info(f"Dropped {n_bad} rows with NaN/Inf values")

    # Drop exact duplicates
    n_before = len(df)
    df = df.drop_duplicates().reset_index(drop=True)
    n_dupes = n_before - len(df)
    if n_dupes > 0:
        logger.info(f"Dropped {n_dupes} duplicate rows")

    logger.info(f"Clean dataset: {len(df)} rows, label distribution: "
                f"{df['Label'].value_counts().to_dict()}")
    return df


def load_cic_sample(n: int = 200_000, seed: int = 42) -> pd.DataFrame:
    """Load CIC-IDS2017 and return a stratified sample.

    Args:
        n: Target sample size. If the dataset is smaller, returns all rows.
        seed: Random seed for reproducibility.

    Returns:
        Stratified sample preserving class proportions.
    """
    df = load_cic_raw()

    if len(df) <= n:
        logger.info(f"Dataset ({len(df)} rows) is smaller than requested sample ({n}), using all")
        return df

    _, sample = train_test_split(
        df, test_size=n, random_state=seed, stratify=df["Label"],
    )
    sample = sample.reset_index(drop=True)

    logger.info(f"Stratified sample: {len(sample)} rows")
    logger.info(f"Class distribution: {sample['Label'].value_counts().to_dict()}")
    return sample


def cic_train_test_split(
    df: pd.DataFrame, test_size: float = 0.3, seed: int = 42,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Stratified train/test split for in-domain CIC experiments.

    Args:
        df: CIC-IDS2017 DataFrame with 'Label' column.
        test_size: Fraction for the test set.
        seed: Random seed.

    Returns:
        (train_df, test_df) tuple.
    """
    # Drop classes with fewer than 2 samples (can't stratify-split them)
    counts = df["Label"].value_counts()
    rare = counts[counts < 2].index.tolist()
    if rare:
        logger.warning(f"Dropping {len(df[df['Label'].isin(rare)])} rows with singleton classes: {rare}")
        df = df[~df["Label"].isin(rare)].reset_index(drop=True)

    train, test = train_test_split(
        df, test_size=test_size, random_state=seed, stratify=df["Label"],
    )
    train = train.reset_index(drop=True)
    test = test.reset_index(drop=True)
    logger.info(f"CIC split: {len(train)} train, {len(test)} test")
    return train, test
