"""Compute comparison metrics between ML and Suricata detection.

Produces:
  - Per-detector metrics: recall, precision, FPR, alert count per attack type
  - Overlap breakdown: both/ML-only/Suricata-only/neither per attack type
  - FP analysis: benign flows flagged, top signatures
  - Example flows per overlap bucket
"""

import pandas as pd
import numpy as np
from loguru import logger


def compute_overlap(
    flows: pd.DataFrame,
    ml_pred: np.ndarray,
    test_indices: np.ndarray,
) -> pd.DataFrame:
    """Add ML predictions and compute overlap categories on the test set.

    Uses suricata_security_detected (ET rules only, excluding protocol
    anomalies like invalid checksums) for overlap computation.

    Args:
        flows: Full flows DataFrame with suricata detection columns and 'Label'.
        ml_pred: Binary ML predictions (0/1) for the test set.
        test_indices: Indices into flows for the test set rows.

    Returns:
        Test-set DataFrame with added columns:
        - ml_detected: bool
        - overlap: one of 'both', 'ml_only', 'suricata_only', 'neither'
          (uses security-only Suricata detection)
        - is_attack: bool (ground truth)
    """
    test_df = flows.iloc[test_indices].copy()
    test_df["ml_detected"] = ml_pred.astype(bool)
    test_df["is_attack"] = test_df["Label"].str.upper() != "BENIGN"

    # Use security-only detection for overlap (not protocol anomalies)
    sur_det = test_df["suricata_security_detected"]

    # Overlap categories (security alerts only)
    conditions = [
        test_df["ml_detected"] & sur_det,
        test_df["ml_detected"] & ~sur_det,
        ~test_df["ml_detected"] & sur_det,
        ~test_df["ml_detected"] & ~sur_det,
    ]
    choices = ["both", "ml_only", "suricata_only", "neither"]
    test_df["overlap"] = np.select(conditions, choices, default="neither")

    return test_df


def per_attack_metrics(test_df: pd.DataFrame) -> dict:
    """Compute detection metrics per attack type.

    Uses suricata_security_detected (ET rules only) for Suricata metrics,
    excluding protocol anomaly alerts.

    Returns:
        Dict mapping attack_type -> {
            count, ml_detected, suricata_detected, both, ml_only,
            suricata_only, neither, ml_recall, suricata_recall, combined_recall,
            suricata_anomaly_detected
        }
    """
    results = {}

    for label in sorted(test_df["Label"].unique()):
        mask = test_df["Label"] == label
        subset = test_df[mask]
        n = len(subset)

        ml_det = subset["ml_detected"].sum()
        sur_sec_det = subset["suricata_security_detected"].sum()
        sur_any_det = subset["suricata_detected"].sum()
        both = ((subset["overlap"] == "both")).sum()
        ml_only = ((subset["overlap"] == "ml_only")).sum()
        sur_only = ((subset["overlap"] == "suricata_only")).sum()
        neither = ((subset["overlap"] == "neither")).sum()
        combined = (subset["ml_detected"] | subset["suricata_security_detected"]).sum()

        results[label] = {
            "count": int(n),
            "ml_detected": int(ml_det),
            "suricata_detected": int(sur_sec_det),
            "suricata_anomaly_detected": int(sur_any_det - sur_sec_det),
            "both": int(both),
            "ml_only": int(ml_only),
            "suricata_only": int(sur_only),
            "neither": int(neither),
            "ml_recall": round(ml_det / n, 4) if n > 0 else 0.0,
            "suricata_recall": round(sur_sec_det / n, 4) if n > 0 else 0.0,
            "combined_recall": round(combined / n, 4) if n > 0 else 0.0,
        }

    return results


def _collect_sigs(df: pd.DataFrame, col: str, top_n: int = 10) -> list[dict]:
    """Collect and count signatures from a list-valued column."""
    all_sigs = []
    for sigs in df[col]:
        if isinstance(sigs, list):
            all_sigs.extend(sigs)
    if not all_sigs:
        return []
    sig_counts = pd.Series(all_sigs).value_counts().head(top_n)
    return [{"signature": sig, "count": int(cnt)} for sig, cnt in sig_counts.items()]


def false_positive_analysis(test_df: pd.DataFrame) -> dict:
    """Analyze false positives on benign flows.

    Reports security-alert FPR (for metrics) and protocol-anomaly FPs
    separately (as noise).
    """
    benign = test_df[~test_df["is_attack"]]
    n_benign = len(benign)

    ml_fp = benign["ml_detected"].sum()
    sur_sec_fp = benign["suricata_security_detected"].sum()
    sur_any_fp = benign["suricata_detected"].sum()
    combined_fp = (benign["ml_detected"] | benign["suricata_security_detected"]).sum()

    # Top security signatures on benign and attack flows
    top_sec_benign = _collect_sigs(
        benign[benign["suricata_security_detected"]], "suricata_security_signatures"
    )
    attack = test_df[test_df["is_attack"]]
    top_sec_attack = _collect_sigs(
        attack[attack["suricata_security_detected"]], "suricata_security_signatures"
    )

    # Protocol anomaly noise stats
    anomaly_only_fp = int(sur_any_fp - sur_sec_fp)
    top_anomaly_benign = _collect_sigs(
        benign[benign["suricata_detected"]], "suricata_signatures"
    )
    # Filter to only SURICATA-prefixed sigs
    top_anomaly_benign = [
        s for s in top_anomaly_benign if s["signature"].startswith("SURICATA ")
    ][:10]

    return {
        "n_benign": int(n_benign),
        "ml_fp": int(ml_fp),
        "suricata_security_fp": int(sur_sec_fp),
        "suricata_anomaly_fp": int(anomaly_only_fp),
        "combined_fp": int(combined_fp),
        "ml_fpr": round(ml_fp / n_benign, 4) if n_benign > 0 else 0.0,
        "suricata_fpr": round(sur_sec_fp / n_benign, 4) if n_benign > 0 else 0.0,
        "suricata_anomaly_fpr": round(anomaly_only_fp / n_benign, 4) if n_benign > 0 else 0.0,
        "combined_fpr": round(combined_fp / n_benign, 4) if n_benign > 0 else 0.0,
        "top_security_sigs_on_benign": top_sec_benign,
        "top_security_sigs_on_attacks": top_sec_attack,
        "top_anomaly_sigs_on_benign": top_anomaly_benign,
    }


def save_example_flows(
    test_df: pd.DataFrame,
    output_dir,
    n_per_bucket: int = 10,
) -> dict[str, str]:
    """Save example flows per overlap bucket to CSV files.

    Args:
        test_df: Test DataFrame with overlap column.
        output_dir: Path to save CSVs.
        n_per_bucket: Number of examples per bucket.

    Returns:
        Dict mapping bucket name -> CSV file path.
    """
    from pathlib import Path
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Columns to include in example CSVs
    keep_cols = [
        "Src IP", "Dst IP", "Src Port", "Dst Port", "Protocol",
        "Timestamp", "Label", "ml_detected", "suricata_security_detected",
        "overlap", "suricata_security_signatures", "suricata_signatures",
    ]
    keep_cols = [c for c in keep_cols if c in test_df.columns]

    saved = {}
    for bucket in ["both", "ml_only", "suricata_only", "neither"]:
        subset = test_df[test_df["overlap"] == bucket]
        # Prioritize attack flows in examples
        attacks = subset[subset["is_attack"]]
        benign = subset[~subset["is_attack"]]
        sample = pd.concat([
            attacks.head(n_per_bucket),
            benign.head(max(0, n_per_bucket - len(attacks.head(n_per_bucket)))),
        ])

        if not sample.empty:
            path = output_dir / f"examples_{bucket}.csv"
            # Convert list columns to strings for CSV
            sample_out = sample[keep_cols].copy()
            for col in sample_out.columns:
                if sample_out[col].apply(lambda x: isinstance(x, list)).any():
                    sample_out[col] = sample_out[col].apply(
                        lambda x: "; ".join(str(s) for s in x) if isinstance(x, list) else x
                    )
            sample_out.to_csv(path, index=False)
            saved[bucket] = str(path)
            logger.info(f"Saved {len(sample)} example flows for '{bucket}' to {path}")

    return saved


def build_comparison_metrics(
    test_df: pd.DataFrame,
    ml_metrics: dict,
    match_stats: dict,
) -> dict:
    """Build the complete comparison metrics dict for metrics.json.

    Args:
        test_df: Test DataFrame with overlap column.
        ml_metrics: Output from ml_binary_pipeline._evaluate_binary().
        match_stats: Output from alert_matcher.match_alerts_to_flows().

    Returns:
        Complete metrics dict ready for JSON serialization.
    """
    attack_metrics = per_attack_metrics(test_df)
    fp_analysis = false_positive_analysis(test_df)

    # Overall detection rates on attack flows (security alerts only for Suricata)
    attack_df = test_df[test_df["is_attack"]]
    n_attack = len(attack_df)
    benign_df = test_df[~test_df["is_attack"]]

    overall = {
        "test_set_size": len(test_df),
        "n_attack_flows": int(n_attack),
        "n_benign_flows": int(len(benign_df)),
        "ml": {
            "attack_recall": round(attack_df["ml_detected"].sum() / n_attack, 4) if n_attack > 0 else 0.0,
            "attack_precision": ml_metrics.get("attack_precision", 0.0),
            "fpr": ml_metrics.get("fpr", 0.0),
            "accuracy": ml_metrics.get("accuracy", 0.0),
            "roc_auc": ml_metrics.get("roc_auc"),
        },
        "suricata": {
            "attack_recall": round(attack_df["suricata_security_detected"].sum() / n_attack, 4) if n_attack > 0 else 0.0,
            "fpr": fp_analysis["suricata_fpr"],
            "total_alerts": match_stats.get("total_alerts", 0),
            "matched_alerts": match_stats.get("matched_alerts", 0),
        },
        "combined": {
            "attack_recall": round(
                (attack_df["ml_detected"] | attack_df["suricata_security_detected"]).sum() / n_attack, 4
            ) if n_attack > 0 else 0.0,
            "fpr": fp_analysis["combined_fpr"],
        },
    }

    return {
        "overall": overall,
        "per_attack_type": attack_metrics,
        "false_positive_analysis": fp_analysis,
        "match_stats": match_stats,
        "ml_metrics": ml_metrics,
    }
