#!/usr/bin/env python3
"""Run the ThreatPulse detection pipeline.

Usage:
    python scripts/run_detection.py --data synthetic   # Demo mode (default)
    python scripts/run_detection.py --data unsw        # UNSW-NB15 test set
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from loguru import logger
from config.settings import settings
from src.detection.detector import ThreatDetector


def main():
    parser = argparse.ArgumentParser(description="Run ThreatPulse detection pipeline")
    parser.add_argument("--data", choices=["synthetic", "unsw"], default="synthetic",
                        help="Data source: 'synthetic' (demo) or 'unsw' (real)")
    args = parser.parse_args()

    if args.data == "unsw":
        input_path = settings.data.raw_dir / "unsw_nb15" / "UNSW_NB15_testing-set.csv"
    else:
        input_path = settings.data.sample_dir / "sample_flows.csv"

    if not input_path.exists():
        logger.error(f"Data not found at {input_path}.")
        sys.exit(1)

    detector = ThreatDetector()
    results = detector.detect_file(str(input_path))

    output_path = settings.data.processed_dir / "detection_results.csv"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    results.to_csv(output_path, index=False)
    logger.info(f"Results saved to {output_path}")

    summary = detector.get_alert_summary()
    logger.info(f"Alert summary: {summary}")

    print(f"\n=== Detection Summary ({args.data} data) ===")
    print(f"Total flows analyzed: {len(results)}")
    print(f"Attacks detected: {(results['predicted_label'] != 'Benign').sum()}")
    print(f"Alerts generated: {summary['total']}")
    print(f"\nSeverity breakdown: {summary['by_severity']}")
    print(f"Attack types: {summary['by_attack_type']}")


if __name__ == "__main__":
    main()
