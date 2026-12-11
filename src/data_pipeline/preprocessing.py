"""Data preprocessing — clean, deduplicate, normalize."""

import numpy as np
import pandas as pd
from loguru import logger


NUMERIC_COLS = [
    "duration", "total_fwd_packets", "total_bwd_packets",
    "total_fwd_bytes", "total_bwd_bytes",
    "fwd_packets_per_sec", "bwd_packets_per_sec",
    "flow_bytes_per_sec", "flow_packets_per_sec",
    "fwd_iat_mean", "bwd_iat_mean",
    "fin_flag_count", "syn_flag_count", "rst_flag_count",
    "psh_flag_count", "ack_flag_count",
]

LABEL_NORMALIZATION = {
    "benign": "Benign",
    "ddos": "DDoS",
    "dos hulk": "DDoS",
    "dos goldeneye": "DDoS",
    "dos slowloris": "DDoS",
    "dos slowhttptest": "DDoS",
    "heartbleed": "DDoS",
    "portscan": "PortScan",
    "ftp-patator": "BruteForce",
    "ssh-patator": "BruteForce",
    "bot": "Botnet",
    "web attack – brute force": "WebAttack",
    "web attack – xss": "WebAttack",
    "web attack – sql injection": "WebAttack",
    "infiltration": "WebAttack",
    "normal": "Benign",
    "exploits": "WebAttack",
    "fuzzers": "WebAttack",
    "generic": "DDoS",
    "reconnaissance": "PortScan",
    "backdoor": "Botnet",
    "analysis": "PortScan",
    "shellcode": "WebAttack",
    "worms": "Botnet",
    "bruteforce": "BruteForce",
    "botnet": "Botnet",
    "webattack": "WebAttack",
    "portscan": "PortScan",
}


def clean_infinities(df: pd.DataFrame) -> pd.DataFrame:
    """Replace inf/-inf with NaN, then fill NaN with 0."""
    numeric = df.select_dtypes(include=[np.number]).columns
    df[numeric] = df[numeric].replace([np.inf, -np.inf], np.nan)
    df[numeric] = df[numeric].fillna(0)
    return df


def remove_duplicates(df: pd.DataFrame) -> pd.DataFrame:
    """Remove exact duplicate rows."""
    before = len(df)
    df = df.drop_duplicates().reset_index(drop=True)
    removed = before - len(df)
    if removed > 0:
        logger.info(f"Removed {removed} duplicate rows")
    return df


def clip_outliers(df: pd.DataFrame, percentile: float = 99.5) -> pd.DataFrame:
    """Clip numeric columns at the given percentile."""
    for col in NUMERIC_COLS:
        if col in df.columns and df[col].dtype in [np.float64, np.int64, np.float32, np.int32]:
            upper = np.percentile(df[col].dropna(), percentile)
            if upper > 0:
                df[col] = df[col].clip(upper=upper)
    return df


def normalize_labels(df: pd.DataFrame) -> pd.DataFrame:
    """Normalize attack labels to the unified set."""
    if "label" not in df.columns:
        df["label"] = "Benign"
        return df

    df["label"] = df["label"].astype(str).str.strip().str.lower()
    df["label"] = df["label"].map(lambda x: LABEL_NORMALIZATION.get(x, "Benign"))
    logger.info(f"Label distribution: {df['label'].value_counts().to_dict()}")
    return df


def preprocess(df: pd.DataFrame) -> pd.DataFrame:
    """Full preprocessing pipeline."""
    logger.info(f"Preprocessing {len(df)} rows")
    df = clean_infinities(df)
    df = remove_duplicates(df)
    df = clip_outliers(df)
    df = normalize_labels(df)
    logger.info(f"Preprocessing complete: {len(df)} rows remain")
    return df
