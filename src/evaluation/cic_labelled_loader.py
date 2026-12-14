"""Load CIC-IDS2017 GeneratedLabelledFlows CSVs.

The GeneratedLabelledFlows version has the 5-tuple (Src IP, Dst IP, Src Port,
Dst Port, Protocol) and Timestamp needed for Suricata alert matching, unlike
the MachineLearningCVE version used in the cross-dataset experiment.
"""

import pandas as pd
import numpy as np
from pathlib import Path
from loguru import logger

from config.settings import settings

# Column names may vary across mirrors. We handle common variants.
# Canonical column names after stripping whitespace:
REQUIRED_5TUPLE = ["Src IP", "Dst IP", "Src Port", "Dst Port", "Protocol"]
REQUIRED_LABEL = "Label"
REQUIRED_TIMESTAMP = "Timestamp"
REQUIRED_DURATION = "Flow Duration"

# Protocol number to string mapping (for matching with Suricata)
PROTO_MAP = {6: "TCP", 17: "UDP", 1: "ICMP", 2: "IGMP"}
PROTO_MAP_REV = {v: k for k, v in PROTO_MAP.items()}


def _fix_12h_timestamps(ts: pd.Series) -> pd.Series:
    """Fix CIC-IDS2017 12-hour clock timestamps that lack AM/PM.

    CIC-IDS2017 GeneratedLabelledFlows uses a 12-hour clock with no AM/PM
    indicator (e.g. "7/7/2017 3:57" means 15:57, not 03:57). The dataset
    was collected during working hours (~08:00-18:00), so:
      - Hours 8-12: correct as-is (morning)
      - Hours 1-7: add 12 hours (afternoon/evening)

    Returns a new Series with corrected timestamps.
    """
    hour = ts.dt.hour
    needs_fix = (hour >= 1) & (hour <= 7)
    n_fixed = needs_fix.sum()
    if n_fixed > 0:
        ts = ts.copy()
        ts.loc[needs_fix] = ts.loc[needs_fix] + pd.Timedelta(hours=12)
        logger.info(
            f"12-hour clock fix: adjusted {n_fixed} timestamps "
            f"(hours 1-7 -> 13-19)"
        )
    return ts


def _detect_columns(df: pd.DataFrame) -> dict[str, str]:
    """Auto-detect column name variants and return a mapping to canonical names.

    Returns dict mapping canonical_name -> actual_column_name.
    Raises ValueError if required columns are missing.
    """
    cols = set(df.columns)

    # Common variants for IP columns
    ip_variants = {
        "Src IP": ["Src IP", "Source IP", "src_ip", "Src_IP"],
        "Dst IP": ["Dst IP", "Destination IP", "Dst_IP", "dst_ip", "Dest IP"],
        "Src Port": ["Src Port", "Source Port", "src_port", "Src_Port"],
        "Dst Port": ["Dst Port", "Destination Port", "dst_port", "Dst_Port", "Dest Port"],
        "Protocol": ["Protocol", "protocol"],
        "Timestamp": ["Timestamp", "timestamp", "Flow Start"],
        "Flow Duration": ["Flow Duration", "flow_duration", "Duration"],
        "Label": ["Label", "label"],
    }

    mapping = {}
    missing = []

    for canonical, variants in ip_variants.items():
        found = False
        for v in variants:
            if v in cols:
                mapping[canonical] = v
                found = True
                break
        if not found:
            missing.append(canonical)

    if missing:
        raise ValueError(
            f"Missing required columns: {missing}. "
            f"Available columns: {sorted(df.columns.tolist())}"
        )

    return mapping


def load_labelled_flows(
    csv_path: str | Path | None = None,
    day_filter: str | None = None,
) -> pd.DataFrame:
    """Load a GeneratedLabelledFlows CSV with 5-tuple and timestamps.

    Args:
        csv_path: Path to a specific CSV, or None to load all CSVs from
            data/raw/cic_pcap/GeneratedLabelledFlows/.
        day_filter: If set, only load CSVs matching this day name
            (e.g., "Friday"). Case-insensitive substring match on filename.

    Returns:
        Cleaned DataFrame with columns: Src IP, Dst IP, Src Port, Dst Port,
        Protocol, Timestamp, Flow Duration, Label, plus all original columns.
    """
    if csv_path is not None:
        csv_path = Path(csv_path)
        if csv_path.is_file():
            csv_files = [csv_path]
        elif csv_path.is_dir():
            csv_files = sorted(csv_path.glob("*.csv"))
        else:
            raise FileNotFoundError(f"Path not found: {csv_path}")
    else:
        base_dir = settings.data.raw_dir / "cic_pcap" / "GeneratedLabelledFlows"
        if not base_dir.exists():
            raise FileNotFoundError(
                f"GeneratedLabelledFlows directory not found at {base_dir}. "
                f"Unzip GeneratedLabelledFlows.zip into data/raw/cic_pcap/"
            )
        csv_files = sorted(base_dir.glob("*.csv"))

    if day_filter:
        csv_files = [f for f in csv_files if day_filter.lower() in f.name.lower()]

    if not csv_files:
        raise FileNotFoundError(
            f"No CSV files found"
            + (f" matching day_filter='{day_filter}'" if day_filter else "")
        )

    frames = []
    for path in csv_files:
        logger.info(f"Reading {path.name}")
        df = pd.read_csv(
            path, low_memory=False, encoding="utf-8", encoding_errors="replace",
        )
        # Strip whitespace from column names (CIC CSVs have leading spaces)
        df.columns = df.columns.str.strip()
        frames.append(df)
        logger.info(f"  {len(df)} rows, {len(df.columns)} columns")

    df = pd.concat(frames, ignore_index=True)
    logger.info(f"Loaded {len(frames)} files: {len(df)} total rows")

    # Auto-detect and normalize column names
    col_map = _detect_columns(df)
    rename = {actual: canonical for canonical, actual in col_map.items() if actual != canonical}
    if rename:
        df = df.rename(columns=rename)
        logger.info(f"Renamed columns: {rename}")

    # Strip label whitespace
    df["Label"] = df["Label"].astype(str).str.strip()

    # Parse timestamps - CIC uses dd/MM/yyyy h:mm (12-hour clock, no AM/PM)
    df["Timestamp"] = pd.to_datetime(df["Timestamp"], dayfirst=True, format="mixed")
    df["Timestamp"] = _fix_12h_timestamps(df["Timestamp"])

    # Ensure numeric types for ports and duration
    df["Src Port"] = pd.to_numeric(df["Src Port"], errors="coerce").fillna(0).astype(int)
    df["Dst Port"] = pd.to_numeric(df["Dst Port"], errors="coerce").fillna(0).astype(int)
    df["Flow Duration"] = pd.to_numeric(df["Flow Duration"], errors="coerce").fillna(0)

    # Map protocol numbers to strings if they're numeric
    if df["Protocol"].dtype in [np.int64, np.float64, int, float]:
        df["Protocol"] = df["Protocol"].map(PROTO_MAP).fillna("OTHER")
    else:
        df["Protocol"] = df["Protocol"].astype(str).str.upper()

    # Compute flow end time (duration is in microseconds)
    df["flow_end"] = df["Timestamp"] + pd.to_timedelta(df["Flow Duration"], unit="us")

    # Clean numeric columns (same pattern as cic_loader.py)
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

    logger.info(
        f"Clean dataset: {len(df)} rows, "
        f"labels: {df['Label'].value_counts().to_dict()}"
    )
    return df
