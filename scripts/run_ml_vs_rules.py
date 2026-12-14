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
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd
from loguru import logger

from config.settings import settings
from src.evaluation.eve_parser import parse_eve_alerts
from src.evaluation.cic_labelled_loader import load_labelled_flows
from src.evaluation.alert_matcher import match_alerts_to_flows, classify_alert
from src.evaluation.ml_binary_pipeline import (
    map_cic_to_schema, train_binary_model, train_temporal_model,
)
from src.evaluation.comparison import (
    compute_overlap, per_attack_metrics, false_positive_analysis,
    save_example_flows, build_comparison_metrics,
)
from src.evaluation.charts import generate_all_charts

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_ROOT / "docs" / "results" / "ml_vs_rules"
EVE_PATH = settings.data.raw_dir / "cic_pcap" / "suricata_output" / "eve.json"

# Documented CIC-IDS2017 Friday attack time windows (ADT, 24-hour)
ATTACK_WINDOWS = {
    "PortScan": (13, 50, 15, 35),   # ~13:50-15:35 (generous bounds around 13:55-15:29)
    "DDoS":     (15, 50, 16, 25),    # ~15:50-16:25 (generous bounds around 15:56-16:16)
    "Bot":      (9, 0, 18, 0),       # Throughout working day
}


def _check_prerequisites():
    """Verify required data files exist."""
    flows_dir = settings.data.raw_dir / "cic_pcap" / "GeneratedLabelledFlows"
    flows_csvs = list(flows_dir.glob("*riday*.csv")) if flows_dir.exists() else []
    if not flows_csvs:
        single = settings.data.raw_dir / "cic_pcap" / "Friday-WorkingHours.csv"
        if single.exists():
            flows_csvs = [single]

    if not flows_csvs:
        logger.error(
            f"Friday GeneratedLabelledFlows CSV not found. "
            f"Expected in {flows_dir}/ or as a single CSV."
        )
        return False

    if not EVE_PATH.exists():
        logger.error(f"Suricata eve.json not found at {EVE_PATH}.")
        return False

    logger.info(f"Found {len(flows_csvs)} Friday CSV(s) and eve.json")
    return True


def _verify_timestamps(df_flows: pd.DataFrame) -> dict:
    """Verify that the 12-hour clock fix placed attack flows in their documented windows.

    Returns a dict of per-label timestamp check results for saving to metrics.json.
    """
    print("\n--- Timestamp Verification (after 12h clock fix) ---")
    print(f"{'Label':<15} {'Count':>8} {'Min Timestamp':>22} {'Max Timestamp':>22} {'Status'}")
    print("-" * 80)

    checks = {}
    for label in sorted(df_flows["Label"].unique()):
        subset = df_flows[df_flows["Label"] == label]
        ts_min = subset["Timestamp"].min()
        ts_max = subset["Timestamp"].max()

        entry = {
            "count": int(len(subset)),
            "min_timestamp": str(ts_min),
            "max_timestamp": str(ts_max),
        }

        if label in ATTACK_WINDOWS:
            w = ATTACK_WINDOWS[label]
            win_start = ts_min.replace(hour=w[0], minute=w[1], second=0)
            win_end = ts_min.replace(hour=w[2], minute=w[3], second=0)
            in_window = ((subset["Timestamp"] >= win_start) &
                         (subset["Timestamp"] <= win_end)).sum()
            pct = in_window / len(subset) * 100
            entry["window"] = f"{w[0]:02d}:{w[1]:02d}-{w[2]:02d}:{w[3]:02d}"
            entry["in_window"] = int(in_window)
            entry["in_window_pct"] = round(pct / 100, 4)

            if in_window == 0:
                status = f"FAIL (0/{len(subset)} in {entry['window']})"
            else:
                status = f"OK ({in_window}/{len(subset)} = {pct:.0f}% in window)"
        else:
            status = "(benign - no window check)"

        checks[label] = entry
        print(f"{label:<15} {len(subset):>8} {str(ts_min):>22} {str(ts_max):>22} {status}")

    # Hard fail if PortScan or DDoS have zero flows in their window
    for label in ["PortScan", "DDoS"]:
        if label not in df_flows["Label"].values:
            continue
        c = checks[label]
        if c.get("in_window", 0) == 0:
            logger.error(
                f"{label} has 0 flows in its documented window ({c['window']}). "
                f"Timestamp fix may be wrong. Aborting."
            )
            sys.exit(1)

    print()
    return checks


def _sanity_check_signatures(df_flows: pd.DataFrame, alerts: pd.DataFrame):
    """Print top 20 ET (security) signatures matched to each attack type.

    If PortScan has zero ET SCAN matches, investigates IP overlap.
    """
    print("\n--- Sanity Check: Top ET signatures per attack type ---")

    for label in ["PortScan", "DDoS", "Bot"]:
        subset = df_flows[df_flows["Label"] == label]
        if subset.empty:
            print(f"\n{label}: no flows")
            continue

        # Collect security signatures from matched flows
        sec_sigs = Counter()
        all_sigs = Counter()
        for _, row in subset.iterrows():
            sigs = row.get("suricata_signatures", [])
            if isinstance(sigs, list):
                for s in sigs:
                    all_sigs[s] += 1
                    if not s.startswith("SURICATA "):
                        sec_sigs[s] += 1

        n_with_alert = subset["suricata_detected"].sum()
        n_with_sec = subset["suricata_security_detected"].sum()
        print(f"\n{label} ({len(subset)} flows):")
        print(f"  Flows with any alert: {n_with_alert}")
        print(f"  Flows with security alert: {n_with_sec}")
        if sec_sigs:
            print(f"  Top ET signatures (top 20):")
            for sig, cnt in sec_sigs.most_common(20):
                print(f"    {cnt:>6}  {sig}")
        else:
            print(f"  No ET signatures matched to {label} flows")

            # Investigate: check if attack IPs appear in eve.json
            if label == "PortScan":
                attack_ips = set(subset["Src IP"].unique()) | set(subset["Dst IP"].unique())
                alert_ips = set(alerts["src_ip"].unique()) | set(alerts["dest_ip"].unique())
                overlap = attack_ips & alert_ips
                print(f"  Investigation: {label} IPs: {attack_ips}")
                print(f"  Investigation: {len(overlap)} of {len(attack_ips)} attack IPs appear in eve.json")

                if overlap:
                    # Check what alerts exist for those IPs
                    for ip in list(overlap)[:3]:
                        ip_alerts = alerts[
                            (alerts["src_ip"] == ip) | (alerts["dest_ip"] == ip)
                        ]
                        et_alerts = ip_alerts[~ip_alerts["signature"].str.startswith("SURICATA ")]
                        print(f"    IP {ip}: {len(ip_alerts)} total alerts, {len(et_alerts)} ET alerts")
                        if not et_alerts.empty:
                            print(f"      ET sigs: {et_alerts['signature'].value_counts().head(5).to_dict()}")

        if all_sigs and not sec_sigs:
            print(f"  Protocol anomaly sigs (noise):")
            for sig, cnt in all_sigs.most_common(5):
                print(f"    {cnt:>6}  {sig}")

    print()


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
    # 1b. Verify timestamps after 12h clock fix
    # ------------------------------------------------------------------
    timestamp_checks = _verify_timestamps(df_flows)

    # ------------------------------------------------------------------
    # 2. Parse Suricata eve.json
    # ------------------------------------------------------------------
    logger.info("\nStep 2: Parsing Suricata eve.json...")
    alerts = parse_eve_alerts(EVE_PATH)
    logger.info(f"Parsed {len(alerts)} alerts")

    # Report alert class breakdown
    sec_count = sum(1 for s in alerts["signature"] if classify_alert(s) == "security")
    anom_count = len(alerts) - sec_count
    logger.info(f"  Security (ET) alerts: {sec_count}")
    logger.info(f"  Protocol anomaly alerts: {anom_count}")

    if alerts.empty:
        logger.error("No alerts found in eve.json. Cannot proceed.")
        sys.exit(1)

    # ------------------------------------------------------------------
    # 3. Match alerts to flows
    # ------------------------------------------------------------------
    logger.info("\nStep 3: Matching Suricata alerts to flows (60s tolerance)...")
    df_flows, match_stats = match_alerts_to_flows(alerts, df_flows)

    if match_stats["match_rate"] < 0.5:
        logger.error(
            f"Match rate is {match_stats['match_rate']:.1%} (< 50%). "
            f"Stopping. Check timezone offset and 5-tuple mapping."
        )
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
    # 3b. Sanity check: top ET signatures per attack type
    # ------------------------------------------------------------------
    _sanity_check_signatures(df_flows, alerts)

    # ------------------------------------------------------------------
    # 3c. Compute full-Friday anomaly coverage per label (validation)
    # ------------------------------------------------------------------
    anomaly_coverage = {}
    for label in sorted(df_flows["Label"].unique()):
        subset = df_flows[df_flows["Label"] == label]
        n = len(subset)
        with_any_alert = int(subset["suricata_detected"].sum())
        with_anomaly = int((subset["suricata_detected"] & ~subset["suricata_security_detected"]).sum())
        with_security = int(subset["suricata_security_detected"].sum())
        # Flows with at least one anomaly alert (may also have security alerts)
        # = with_any_alert - flows with ONLY security alerts
        # A flow with both counts in both columns, so:
        # with_anomaly_any = with_any_alert (since all alert-having flows have at least some alert)
        # But we want specifically "has anomaly alert". The safest: with_any - with_only_security
        # with_only_security = with_security - with_both
        # with_both = flows where both are True
        with_both = int((subset["suricata_detected"] & subset["suricata_security_detected"]).sum())
        with_only_security = with_security - with_both
        with_anomaly_alert = with_any_alert - with_only_security

        anomaly_coverage[label] = {
            "total_flows": n,
            "flows_with_any_alert": with_any_alert,
            "flows_with_anomaly_alert": int(with_anomaly_alert),
            "flows_with_security_alert": with_security,
            "anomaly_coverage_pct": round(with_anomaly_alert / n, 4) if n > 0 else 0.0,
        }

    logger.info("Full-Friday anomaly coverage per label:")
    for label, cov in anomaly_coverage.items():
        logger.info(
            f"  {label}: {cov['flows_with_anomaly_alert']:,}/{cov['total_flows']:,} "
            f"({cov['anomaly_coverage_pct']:.2%}) have anomaly alerts"
        )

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

    # Add validation data (full-Friday, not just test set)
    metrics["validation"] = {
        "timestamp_checks": timestamp_checks,
        "anomaly_coverage": anomaly_coverage,
    }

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
    # 7. Save example flows (use relative paths)
    # ------------------------------------------------------------------
    logger.info("\nStep 7: Saving example flows...")
    examples = save_example_flows(test_df, RESULTS_DIR)
    # Convert to repo-relative paths
    metrics["example_files"] = {
        k: str(Path(v).relative_to(PROJECT_ROOT))
        for k, v in examples.items()
    }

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
                df_mon_thu = load_labelled_flows(flows_dir)
                is_friday = df_mon_thu["Timestamp"].dt.dayofweek == 4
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

    print(f"\n{'Metric':<25} {'ML (XGBoost)':>15} {'Suricata(ET)':>15} {'Combined':>15}")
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
        ab = ms.get("alert_breakdown", {})
        if ab:
            print(f"  Security (ET) alerts: {ab.get('matched_security', '?')}/{ab.get('total_security', '?')} matched")
            print(f"  Protocol anomaly alerts: {ab.get('matched_protocol_anomaly', '?')}/{ab.get('total_protocol_anomaly', '?')} matched")

    # Protocol anomaly noise
    fp = metrics.get("false_positive_analysis", {})
    if fp:
        print(f"\nProtocol anomaly noise on benign: {fp.get('suricata_anomaly_fp', 0)} flows "
              f"({fp.get('suricata_anomaly_fpr', 0):.2%} FPR)")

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
