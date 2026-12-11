#!/usr/bin/env python3
"""Run the ThreatPulse detection pipeline on sample data."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from loguru import logger
from config.settings import settings
from src.detection.detector import ThreatDetector


def main():
    sample_path = settings.data.sample_dir / "sample_flows.csv"
    if not sample_path.exists():
        logger.error("Sample data not found. Run generate_sample_data.py first.")
        sys.exit(1)

    detector = ThreatDetector()
    results = detector.detect_file(str(sample_path))

    # Save results
    output_path = settings.data.processed_dir / "detection_results.csv"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    results.to_csv(output_path, index=False)
    logger.info(f"Results saved to {output_path}")

    # Print summary
    summary = detector.get_alert_summary()
    logger.info(f"Alert summary: {summary}")

    print("\n=== Detection Summary ===")
    print(f"Total flows analyzed: {len(results)}")
    print(f"Attacks detected: {(results['predicted_label'] != 'Benign').sum()}")
    print(f"Alerts generated: {summary['total']}")
    print(f"\nSeverity breakdown: {summary['by_severity']}")
    print(f"Attack types: {summary['by_attack_type']}")


if __name__ == "__main__":
    main()
