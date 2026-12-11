"""Data ingestion — load CSVs, detect format, unify schema."""

import pandas as pd
from pathlib import Path
from loguru import logger

# Unified column names
UNIFIED_COLUMNS = [
    "timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
    "duration", "total_fwd_packets", "total_bwd_packets",
    "total_fwd_bytes", "total_bwd_bytes",
    "fwd_packets_per_sec", "bwd_packets_per_sec",
    "flow_bytes_per_sec", "flow_packets_per_sec",
    "fwd_iat_mean", "bwd_iat_mean",
    "fin_flag_count", "syn_flag_count", "rst_flag_count",
    "psh_flag_count", "ack_flag_count", "label",
]

# Column mappings for known datasets
CICIDS_MAP = {
    "Flow ID": None,
    "Source IP": "src_ip",
    "Source Port": "src_port",
    "Destination IP": "dst_ip",
    "Destination Port": "dst_port",
    "Protocol": "protocol",
    "Timestamp": "timestamp",
    "Flow Duration": "duration",
    "Total Fwd Packets": "total_fwd_packets",
    "Total Backward Packets": "total_bwd_packets",
    "Total Length of Fwd Packets": "total_fwd_bytes",
    "Total Length of Bwd Packets": "total_bwd_bytes",
    "Fwd Packets/s": "fwd_packets_per_sec",
    "Bwd Packets/s": "bwd_packets_per_sec",
    "Flow Bytes/s": "flow_bytes_per_sec",
    "Flow Packets/s": "flow_packets_per_sec",
    "Fwd IAT Mean": "fwd_iat_mean",
    "Bwd IAT Mean": "bwd_iat_mean",
    "FIN Flag Count": "fin_flag_count",
    "SYN Flag Count": "syn_flag_count",
    "RST Flag Count": "rst_flag_count",
    "PSH Flag Count": "psh_flag_count",
    "ACK Flag Count": "ack_flag_count",
    "Label": "label",
}


def detect_format(df: pd.DataFrame) -> str:
    """Detect whether a DataFrame is CICIDS, UNSW-NB15, or ThreatPulse native."""
    cols = set(df.columns)
    if "Source IP" in cols and "Flow Duration" in cols:
        return "cicids"
    if "srcip" in cols and "attack_cat" in cols:
        return "unsw"
    if "src_ip" in cols and "total_fwd_packets" in cols:
        return "native"
    return "unknown"


def _map_cicids(df: pd.DataFrame) -> pd.DataFrame:
    rename = {k: v for k, v in CICIDS_MAP.items() if v is not None and k in df.columns}
    df = df.rename(columns=rename)
    return df


def _map_unsw(df: pd.DataFrame) -> pd.DataFrame:
    rename = {
        "srcip": "src_ip", "dstip": "dst_ip",
        "sport": "src_port", "dsport": "dst_port",
        "proto": "protocol", "dur": "duration",
        "spkts": "total_fwd_packets", "dpkts": "total_bwd_packets",
        "sbytes": "total_fwd_bytes", "dbytes": "total_bwd_bytes",
        "attack_cat": "label",
    }
    df = df.rename(columns={k: v for k, v in rename.items() if k in df.columns})
    return df


def load_csv(path: str | Path, nrows: int | None = None) -> pd.DataFrame:
    """Load a CSV file, detect its format, and unify the schema."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Data file not found: {path}")

    logger.info(f"Loading data from {path}")
    df = pd.read_csv(path, nrows=nrows, low_memory=False)
    df.columns = df.columns.str.strip()

    fmt = detect_format(df)
    logger.info(f"Detected format: {fmt}")

    if fmt == "cicids":
        df = _map_cicids(df)
    elif fmt == "unsw":
        df = _map_unsw(df)
    elif fmt == "native":
        pass
    else:
        logger.warning("Unknown format — attempting to use columns as-is")

    # Ensure all unified columns exist
    for col in UNIFIED_COLUMNS:
        if col not in df.columns:
            if col == "timestamp":
                from datetime import datetime
                df[col] = datetime.now().isoformat()
            elif col == "label":
                df[col] = "Benign"
            else:
                df[col] = 0

    logger.info(f"Loaded {len(df)} rows with {len(df.columns)} columns")
    return df
