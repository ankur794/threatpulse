#!/usr/bin/env python3
"""ML vs Rules (Suricata) comparison experiment.

Runs both ML (binary XGBoost) and Suricata signature-based detection on the
same CIC-IDS2017 Friday test flows and compares detection overlap.

Prerequisites:
  1. Friday GeneratedLabelledFlows CSV in data/raw/cic_pcap/GeneratedLabelledFlows/
  2. Suricata eve.json in data/raw/cic_pcap/suricata_output/eve.json
     (run scripts/run_suricata.sh first)

Outputs:
  docs/results/ml_vs_rules/metrics.json
  docs/results/ml_vs_rules/detection_by_attack.png
  docs/results/ml_vs_rules/overlap.png
  docs/results/ml_vs_rules/false_positives.png
  docs/results/ml_vs_rules/examples_*.csv

Optional stretch experiment (if Monday-Thursday CSVs are available):
  Train on Mon-Thu, test on all Friday flows (PortScan & Bot are unseen).
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from loguru import logger

from config.settings import settings
from src.evaluation.eve_parser import parse_eve_alerts
from src.evaluation.cic_labelled_loader import load_labelled_flows
from src.evaluation.alert_matcher import match_alerts_to_flows
from src.evaluation.ml_binary_pipeline import (
    map_cic_to_schema, train_binary_model, train_temporal_model,
)
from src.evaluation.comparison import (
    compute_overlap, per_attack_metrics, false_positive_analysis,
    save_example_flows, build_comparison_metrics,
)
from src.evaluation.charts import generate_all_charts

RESULTS_DIR = Path(settings.data.dir).parent / "docs" / "results" / "ml_vs_rules"
EVE_PATH = settings.data.raw_dir / "cic_pcap" / "suricata_output" / "eve.json"


def _check_prerequisites():
    """Verify required data files exist."""
    # Check for GeneratedLabelledFlows
    flows_dir = settings.data.raw_dir / "cic_pcap" / "GeneratedLabelledFlows"
    flows_csvs = list(flows_dir.glob("*riday*.csv")) if flows_dir.exists() else []
    if not flows_csvs:
        # Also check for a single Friday CSV directly
        single = settings.data.raw_dir / "cic_pcap" / "Friday-WorkingHours.csv"
        if single.exists():
            flows_csvs = [single]

    if not flows_csvs:
        logger.error(
            f"Friday GeneratedLabelledFlows CSV not found. "
            f"Expected in {flows_dir}/ or as a single CSV. "
            f"Download from https://www.unb.ca/cic/datasets/ids-2017.html "
            f"(GeneratedLabelledFlows version, not MachineLearningCVE)."
        )
        return False

    # Check for eve.json
    if not EVE_PATH.exists():
        logger.error(
            f"Suricata eve.json not found at {EVE_PATH}. "
            f"Run scripts/run_suricata.sh first."
        )
        return False

    logger.info(f"Found {len(flows_csvs)} Friday CSV(s) and eve.json")
    return True


def main():
    logger.info("=" * 60)
    logger.info("ML vs Rules (Suricata) Comparison Experiment")
    logger.info("=" * 60)

    if not _check_prerequisites():
        sys.exit(1)

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # 1. Load Friday labelled flows
    # ------------------------------------------------------------------
    logger.info("Step 1: Loading Friday GeneratedLabelledFlows...")
    flows_dir = settings.data.raw_dir / "cic_pcap" / "GeneratedLabelledFlows"
    if flows_dir.exists():
        df_flows = load_labelled_flows(flows_dir, day_filter="Friday")
    else:
        df_flows = load_labelled_flows(
            settings.data.raw_dir / "cic_pcap" / "Friday-WorkingHours.csv"
        )

    logger.info(f"Loaded {len(df_flows)} Friday flows")
    logger.info(f"Label distribution:\n{df_flows['Label'].value_counts().to_string()}")

    # ------------------------------------------------------------------
    # 2. Parse Suricata eve.json
    # ------------------------------------------------------------------
    logger.info("\nStep 2: Parsing Suricata eve.json...")
    alerts = parse_eve_alerts(EVE_PATH)
    logger.info(f"Parsed {len(alerts)} alerts")

    if alerts.empty:
        logger.error("No alerts found in eve.json. Cannot proceed.")
        sys.exit(1)

    # ------------------------------------------------------------------
    # 3. Match alerts to flows
    # ------------------------------------------------------------------
    logger.info("\nStep 3: Matching Suricata alerts to flows...")
    df_flows, match_stats = match_alerts_to_flows(alerts, df_flows)

    if match_stats["match_rate"] < 0.5:
        logger.error(
            f"Match rate is {match_stats['match_rate']:.1%} (< 50%). "
            f"Stopping. Check timezone offset and 5-tuple mapping."
        )
        # Save diagnostic info before exiting
        diag_path = RESULTS_DIR / "match_diagnostics.json"
        with open(diag_path, "w") as f:
            json.dump({
                "match_stats": match_stats,
                "sample_alerts": alerts.head(5).to_dict(orient="records"),
                "sample_flows": df_flows.head(5)[
                    ["Src IP", "Dst IP", "Src Port", "Dst Port", "Protocol", "Timestamp"]
                ].astype(str).to_dict(orient="records"),
            }, f, indent=2, default=str)
        logger.info(f"Diagnostics saved to {diag_path}")
        sys.exit(1)

    # ------------------------------------------------------------------
    # 4. Train ML and predict on test set (70/30 split)
    # ------------------------------------------------------------------
    logger.info("\nStep 4: Training binary ML model (70/30 split)...")
    df_mapped = map_cic_to_schema(df_flows)
    model_result = train_binary_model(df_mapped, test_size=0.3, seed=42)

    logger.info(f"ML metrics: {model_result['metrics']}")

    # ------------------------------------------------------------------
    # 5. Compute comparison metrics
    # ------------------------------------------------------------------
    logger.info("\nStep 5: Computing comparison metrics...")
    test_df = compute_overlap(
        df_flows, model_result["y_pred"], model_result["test_indices"],
    )

    metrics = build_comparison_metrics(
        test_df, model_result["metrics"], match_stats,
    )

    # Add metadata
    metrics["generated_at"] = datetime.now(timezone.utc).isoformat()
    metrics["experiment"] = "ml_vs_rules_70_30_split"
    metrics["dataset"] = "CIC-IDS2017 Friday GeneratedLabelledFlows"
    metrics["n_friday_flows"] = len(df_flows)

    # ------------------------------------------------------------------
    # 6. Generate charts
    # ------------------------------------------------------------------
    logger.info("\nStep 6: Generating charts...")
    generate_all_charts(metrics, RESULTS_DIR)

    # ------------------------------------------------------------------
    # 7. Save example flows
    # ------------------------------------------------------------------
    logger.info("\nStep 7: Saving example flows...")
    examples = save_example_flows(test_df, RESULTS_DIR)
    metrics["example_files"] = examples

    # ------------------------------------------------------------------
    # 8. Stretch experiment: temporal split (Mon-Thu train, Fri test)
    # ------------------------------------------------------------------
    flows_dir = settings.data.raw_dir / "cic_pcap" / "GeneratedLabelledFlows"
    if flows_dir.exists():
        mon_thu_csvs = [
            f for f in flows_dir.glob("*.csv")
            if not any(d in f.name.lower() for d in ["friday"])
        ]
        if mon_thu_csvs:
            logger.info("\nStep 8 (Stretch): Temporal split (Mon-Thu -> Friday)...")
            try:
                df_train_temporal = load_labelled_flows(flows_dir, day_filter=None)
                # Separate Mon-Thu and Friday
                # This is tricky since we need to filter by filename, but we loaded all.
                # Reload separately:
                df_mon_thu = load_labelled_flows(flows_dir)
                # Filter out Friday by checking timestamps (July 7 is Friday)
                is_friday = df_mon_thu["Timestamp"].dt.dayofweek == 4  # Friday = 4
                df_train_t = map_cic_to_schema(df_mon_thu[~is_friday].reset_index(drop=True))
                df_test_t = map_cic_to_schema(df_mon_thu[is_friday].reset_index(drop=True))

                if len(df_train_t) > 0 and len(df_test_t) > 0:
                    temporal_result = train_temporal_model(df_train_t, df_test_t, seed=42)
                    metrics["temporal_experiment"] = {
                        "description": "Train Mon-Thu, test all Friday",
                        "train_size": temporal_result["metrics"]["train_size"],
                        "test_size": temporal_result["metrics"]["test_size"],
                        "metrics": temporal_result["metrics"],
                    }
                    logger.info(f"Temporal metrics: {temporal_result['metrics']}")
                else:
                    logger.info("Not enough data for temporal split, skipping")
            except Exception as e:
                logger.warning(f"Stretch experiment failed: {e}")
        else:
            logger.info("\nStep 8 (Stretch): Skipped - no Mon-Thu CSVs available")
    else:
        logger.info("\nStep 8 (Stretch): Skipped - no GeneratedLabelledFlows directory")

    # ------------------------------------------------------------------
    # 9. Save metrics.json
    # ------------------------------------------------------------------
    metrics_path = RESULTS_DIR / "metrics.json"
    with open(metrics_path, "w") as f:
        json.dump(metrics, f, indent=2, default=str)
    logger.info(f"\nSaved all metrics to {metrics_path}")

    # ------------------------------------------------------------------
    # 10. Print summary
    # ------------------------------------------------------------------
    _print_summary(metrics)


def _print_summary(metrics: dict):
    """Print a formatted summary table."""
    overall = metrics.get("overall", {})
    ml = overall.get("ml", {})
    sur = overall.get("suricata", {})
    comb = overall.get("combined", {})

    print("\n" + "=" * 70)
    print("ML vs RULES (SURICATA) COMPARISON RESULTS")
    print("=" * 70)

    print(f"\nTest set: {overall.get('test_set_size', '?')} flows "
          f"({overall.get('n_attack_flows', '?')} attack, "
          f"{overall.get('n_benign_flows', '?')} benign)")

    print(f"\n{'Metric':<25} {'ML (XGBoost)':>15} {'Suricata':>15} {'Combined':>15}")
    print("-" * 70)
    print(f"{'Attack Recall':<25} {ml.get('attack_recall', 'N/A'):>15} "
          f"{sur.get('attack_recall', 'N/A'):>15} {comb.get('attack_recall', 'N/A'):>15}")
    print(f"{'FPR on Benign':<25} {ml.get('fpr', 'N/A'):>15} "
          f"{sur.get('fpr', 'N/A'):>15} {comb.get('fpr', 'N/A'):>15}")
    print(f"{'Accuracy':<25} {ml.get('accuracy', 'N/A'):>15} {'N/A':>15} {'N/A':>15}")
    print(f"{'ROC-AUC':<25} {ml.get('roc_auc', 'N/A'):>15} {'N/A':>15} {'N/A':>15}")

    # Per-attack breakdown
    per_attack = metrics.get("per_attack_type", {})
    if per_attack:
        print(f"\n{'Attack Type':<20} {'Count':>8} {'ML Recall':>12} {'Suricata':>12} {'Combined':>12}")
        print("-" * 64)
        for attack_type, m in sorted(per_attack.items()):
            print(f"{attack_type:<20} {m['count']:>8} {m['ml_recall']:>12.4f} "
                  f"{m['suricata_recall']:>12.4f} {m['combined_recall']:>12.4f}")

    # Match stats
    ms = metrics.get("match_stats", {})
    if ms:
        print(f"\nSuricata alert matching: {ms.get('matched_alerts', '?')}/{ms.get('total_alerts', '?')} "
              f"({ms.get('match_rate', 0):.1%} match rate)")
        print(f"Timezone offset: +{ms.get('tz_offset_hours', '?')}h (flow local -> UTC)")

    # Temporal experiment
    temporal = metrics.get("temporal_experiment")
    if temporal:
        tm = temporal["metrics"]
        print(f"\n--- Temporal Split (Mon-Thu -> Friday) ---")
        print(f"Train: {temporal['train_size']}, Test: {temporal['test_size']}")
        print(f"Accuracy: {tm['accuracy']:.4f} | Attack Recall: {tm['attack_recall']:.4f} | "
              f"FPR: {tm['fpr']:.4f}")

    print("=" * 70)
    print(f"\nResults saved to {RESULTS_DIR}/")


if __name__ == "__main__":
    main()
