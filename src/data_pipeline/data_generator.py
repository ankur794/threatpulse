"""Synthetic network flow data generator for demo mode."""

import numpy as np
import pandas as pd
from datetime import datetime, timedelta
from loguru import logger


ATTACK_PROFILES = {
    "Benign": {
        "duration": (0.01, 120.0),
        "fwd_packets": (1, 50),
        "bwd_packets": (1, 50),
        "fwd_bytes": (40, 15000),
        "bwd_bytes": (40, 15000),
        "dst_ports": [80, 443, 8080, 53, 22, 25, 110, 993, 587, 3306],
        "syn_flag": (0, 1),
        "fin_flag": (0, 1),
        "rst_flag": (0, 0),
        "psh_flag": (0, 2),
    },
    "DDoS": {
        "duration": (0.0, 0.5),
        "fwd_packets": (100, 10000),
        "bwd_packets": (0, 5),
        "fwd_bytes": (5000, 500000),
        "bwd_bytes": (0, 500),
        "dst_ports": [80, 443, 53],
        "syn_flag": (5, 100),
        "fin_flag": (0, 0),
        "rst_flag": (0, 5),
        "psh_flag": (0, 1),
    },
    "PortScan": {
        "duration": (0.0, 0.01),
        "fwd_packets": (1, 3),
        "bwd_packets": (0, 2),
        "fwd_bytes": (40, 120),
        "bwd_bytes": (0, 80),
        "dst_ports": list(range(1, 1024)),
        "syn_flag": (1, 3),
        "fin_flag": (0, 0),
        "rst_flag": (0, 2),
        "psh_flag": (0, 0),
    },
    "BruteForce": {
        "duration": (0.1, 5.0),
        "fwd_packets": (3, 20),
        "bwd_packets": (3, 20),
        "fwd_bytes": (100, 2000),
        "bwd_bytes": (100, 2000),
        "dst_ports": [22, 3389, 21, 23, 445],
        "syn_flag": (1, 3),
        "fin_flag": (0, 1),
        "rst_flag": (0, 3),
        "psh_flag": (1, 5),
    },
    "Botnet": {
        "duration": (10.0, 3600.0),
        "fwd_packets": (5, 100),
        "bwd_packets": (5, 100),
        "fwd_bytes": (200, 10000),
        "bwd_bytes": (200, 10000),
        "dst_ports": [6667, 8443, 4444, 1337, 31337],
        "syn_flag": (1, 2),
        "fin_flag": (0, 1),
        "rst_flag": (0, 1),
        "psh_flag": (2, 10),
    },
    "WebAttack": {
        "duration": (0.5, 30.0),
        "fwd_packets": (5, 50),
        "bwd_packets": (3, 30),
        "fwd_bytes": (500, 50000),
        "bwd_bytes": (200, 20000),
        "dst_ports": [80, 443, 8080, 8443],
        "syn_flag": (1, 2),
        "fin_flag": (0, 1),
        "rst_flag": (0, 1),
        "psh_flag": (3, 15),
    },
}

# Known malicious IPs for demo correlation
MALICIOUS_IPS = [
    "185.220.101.42", "23.129.64.210", "171.25.193.78",
    "198.98.56.149", "89.248.167.131", "45.155.205.233",
    "192.42.116.16", "104.244.76.13", "209.141.47.9",
    "185.56.80.65",
]

BENIGN_SRC_IPS = [f"192.168.1.{i}" for i in range(10, 60)]
BENIGN_DST_IPS = [f"10.0.0.{i}" for i in range(1, 20)] + [
    "8.8.8.8", "1.1.1.1", "172.217.14.206", "151.101.1.69",
]


def _rand_int(rng: np.random.Generator, low: int, high: int) -> int:
    """Safe integer random — returns low when low == high."""
    if low >= high:
        return low
    return int(rng.integers(low, high))


def _random_ip(rng: np.random.Generator) -> str:
    return f"{rng.integers(1, 224)}.{rng.integers(0, 256)}.{rng.integers(0, 256)}.{rng.integers(1, 255)}"


def generate_flows(
    n_total: int = 10000,
    attack_ratio: float = 0.3,
    seed: int = 42,
    start_time: datetime | None = None,
) -> pd.DataFrame:
    """Generate synthetic network flows with realistic attack signatures."""
    rng = np.random.default_rng(seed)
    if start_time is None:
        start_time = datetime(2024, 1, 15, 8, 0, 0)

    n_attack = int(n_total * attack_ratio)
    n_benign = n_total - n_attack
    attack_types = ["DDoS", "PortScan", "BruteForce", "Botnet", "WebAttack"]
    attack_weights = [0.25, 0.25, 0.20, 0.15, 0.15]

    labels = ["Benign"] * n_benign
    for _ in range(n_attack):
        labels.append(rng.choice(attack_types, p=attack_weights))
    rng.shuffle(labels)

    rows = []
    for i, label in enumerate(labels):
        profile = ATTACK_PROFILES[label]
        ts = start_time + timedelta(seconds=float(rng.uniform(0, 86400)))

        if label == "Benign":
            src_ip = rng.choice(BENIGN_SRC_IPS)
            dst_ip = rng.choice(BENIGN_DST_IPS)
        else:
            src_ip = rng.choice(MALICIOUS_IPS) if rng.random() < 0.6 else _random_ip(rng)
            dst_ip = rng.choice(BENIGN_DST_IPS) if rng.random() < 0.7 else _random_ip(rng)

        duration = float(rng.uniform(*profile["duration"]))
        fwd_pkts = int(rng.integers(*profile["fwd_packets"]))
        bwd_pkts = int(rng.integers(*profile["bwd_packets"]))
        fwd_bytes = int(rng.integers(*profile["fwd_bytes"]))
        bwd_bytes = int(rng.integers(*profile["bwd_bytes"]))

        safe_dur = max(duration, 0.001)
        fwd_pps = fwd_pkts / safe_dur
        bwd_pps = bwd_pkts / safe_dur
        flow_bps = (fwd_bytes + bwd_bytes) / safe_dur
        flow_pps = (fwd_pkts + bwd_pkts) / safe_dur
        fwd_iat = safe_dur / max(fwd_pkts, 1) * 1e6
        bwd_iat = safe_dur / max(bwd_pkts, 1) * 1e6

        rows.append({
            "timestamp": ts.isoformat(),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": int(rng.integers(1024, 65535)),
            "dst_port": int(rng.choice(profile["dst_ports"])),
            "protocol": int(rng.choice([6, 17]) if label == "Benign" else 6),
            "duration": round(duration, 6),
            "total_fwd_packets": fwd_pkts,
            "total_bwd_packets": bwd_pkts,
            "total_fwd_bytes": fwd_bytes,
            "total_bwd_bytes": bwd_bytes,
            "fwd_packets_per_sec": round(fwd_pps, 2),
            "bwd_packets_per_sec": round(bwd_pps, 2),
            "flow_bytes_per_sec": round(flow_bps, 2),
            "flow_packets_per_sec": round(flow_pps, 2),
            "fwd_iat_mean": round(fwd_iat, 2),
            "bwd_iat_mean": round(bwd_iat, 2),
            "fin_flag_count": _rand_int(rng, *profile["fin_flag"]),
            "syn_flag_count": _rand_int(rng, *profile["syn_flag"]),
            "rst_flag_count": _rand_int(rng, *profile["rst_flag"]),
            "psh_flag_count": _rand_int(rng, *profile["psh_flag"]),
            "ack_flag_count": _rand_int(rng, 0, 5),
            "label": label,
        })

    df = pd.DataFrame(rows).sort_values("timestamp").reset_index(drop=True)
    logger.info(f"Generated {len(df)} synthetic flows: {df['label'].value_counts().to_dict()}")
    return df
