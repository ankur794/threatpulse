#!/usr/bin/env python3
"""Generate sample data for ThreatPulse demo mode."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config.settings import settings
from src.data_pipeline.data_generator import generate_flows
from loguru import logger


def main():
    output_dir = settings.data.sample_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / "sample_flows.csv"

    logger.info("Generating 10,000 synthetic network flows...")
    df = generate_flows(n_total=10000, attack_ratio=0.3, seed=42)
    df.to_csv(output_path, index=False)
    logger.info(f"Saved to {output_path}")
    logger.info(f"Label distribution:\n{df['label'].value_counts().to_string()}")

    # Also generate sample threats CSV
    _generate_sample_threats(output_dir)


def _generate_sample_threats(output_dir: Path):
    """Generate pre-populated threat intel data for demo mode."""
    import pandas as pd
    threats = [
        {"ip": "185.220.101.42", "pulse_count": 12, "threat_score": 85, "tags": "tor,exit-node,malicious", "country": "DE", "source": "OTX"},
        {"ip": "23.129.64.210", "pulse_count": 8, "threat_score": 78, "tags": "tor,exit-node", "country": "US", "source": "OTX"},
        {"ip": "171.25.193.78", "pulse_count": 15, "threat_score": 92, "tags": "tor,c2,botnet", "country": "SE", "source": "OTX"},
        {"ip": "198.98.56.149", "pulse_count": 6, "threat_score": 65, "tags": "scanner,brute-force", "country": "US", "source": "OTX"},
        {"ip": "89.248.167.131", "pulse_count": 20, "threat_score": 95, "tags": "scanner,exploit,brute-force", "country": "NL", "source": "OTX"},
        {"ip": "45.155.205.233", "pulse_count": 10, "threat_score": 88, "tags": "malware,c2,phishing", "country": "RU", "source": "OTX"},
        {"ip": "192.42.116.16", "pulse_count": 5, "threat_score": 55, "tags": "tor,exit-node", "country": "NL", "source": "OTX"},
        {"ip": "104.244.76.13", "pulse_count": 7, "threat_score": 72, "tags": "tor,abuse", "country": "LU", "source": "OTX"},
        {"ip": "209.141.47.9", "pulse_count": 9, "threat_score": 80, "tags": "scanner,exploit", "country": "US", "source": "OTX"},
        {"ip": "185.56.80.65", "pulse_count": 11, "threat_score": 83, "tags": "malware,dropper,c2", "country": "NL", "source": "OTX"},
    ]
    df = pd.DataFrame(threats)
    path = output_dir / "sample_threats.csv"
    df.to_csv(path, index=False)
    logger.info(f"Saved sample threats to {path}")


if __name__ == "__main__":
    main()
