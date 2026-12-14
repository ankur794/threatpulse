"""Generate matplotlib charts for ML vs Rules comparison.

Charts:
  1. detection_by_attack.png - Grouped bar: detection rate per attack type
  2. overlap.png - Stacked bar per attack type: both / ML only / Suricata only / neither
  3. false_positives.png - Side-by-side bars: FP rate on benign flows
"""

from pathlib import Path

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from loguru import logger


# Consistent color scheme
COLORS = {
    "ml": "#2563eb",        # Blue
    "suricata": "#dc2626",  # Red
    "combined": "#16a34a",  # Green
    "both": "#7c3aed",      # Purple
    "ml_only": "#2563eb",   # Blue
    "suricata_only": "#dc2626",  # Red
    "neither": "#94a3b8",   # Gray
}


def plot_detection_by_attack(
    per_attack: dict,
    output_path: str | Path,
):
    """Grouped bar chart: detection rate per attack type for ML / Suricata / Combined.

    Args:
        per_attack: Dict from comparison.per_attack_metrics().
        output_path: Path to save the chart.
    """
    # Filter to attack types only (exclude BENIGN)
    attack_types = [k for k in per_attack if k.upper() != "BENIGN"]
    if not attack_types:
        logger.warning("No attack types found for detection chart")
        return

    ml_rates = [per_attack[a]["ml_recall"] for a in attack_types]
    sur_rates = [per_attack[a]["suricata_recall"] for a in attack_types]
    combined_rates = [per_attack[a]["combined_recall"] for a in attack_types]

    x = np.arange(len(attack_types))
    width = 0.25

    fig, ax = plt.subplots(figsize=(max(10, len(attack_types) * 1.5), 6))

    bars_ml = ax.bar(x - width, ml_rates, width, label="ML (XGBoost)",
                     color=COLORS["ml"], alpha=0.85)
    bars_sur = ax.bar(x, sur_rates, width, label="Suricata (Rules)",
                      color=COLORS["suricata"], alpha=0.85)
    bars_comb = ax.bar(x + width, combined_rates, width, label="Combined",
                       color=COLORS["combined"], alpha=0.85)

    # Value labels
    for bars in [bars_ml, bars_sur, bars_comb]:
        for bar in bars:
            h = bar.get_height()
            if h > 0:
                ax.text(bar.get_x() + bar.get_width() / 2, h + 0.01,
                        f"{h:.2f}", ha="center", va="bottom", fontsize=8)

    ax.set_xlabel("Attack Type", fontsize=12)
    ax.set_ylabel("Detection Rate (Recall)", fontsize=12)
    ax.set_title("Detection Rate by Attack Type: ML vs Suricata vs Combined", fontsize=14)
    ax.set_xticks(x)
    ax.set_xticklabels(attack_types, rotation=30, ha="right")
    ax.legend(fontsize=10)
    ax.set_ylim(0, 1.15)
    ax.grid(axis="y", alpha=0.3)
    plt.tight_layout()

    fig.savefig(str(output_path), dpi=150, bbox_inches="tight")
    plt.close(fig)
    logger.info(f"Saved detection chart to {output_path}")


def plot_overlap(
    per_attack: dict,
    output_path: str | Path,
):
    """Stacked bar per attack type showing overlap breakdown.

    Args:
        per_attack: Dict from comparison.per_attack_metrics().
        output_path: Path to save the chart.
    """
    attack_types = [k for k in per_attack if k.upper() != "BENIGN"]
    if not attack_types:
        logger.warning("No attack types found for overlap chart")
        return

    both_vals = [per_attack[a]["both"] for a in attack_types]
    ml_only_vals = [per_attack[a]["ml_only"] for a in attack_types]
    sur_only_vals = [per_attack[a]["suricata_only"] for a in attack_types]
    neither_vals = [per_attack[a]["neither"] for a in attack_types]

    # Convert to percentages
    totals = [per_attack[a]["count"] for a in attack_types]
    both_pct = [b / t * 100 if t > 0 else 0 for b, t in zip(both_vals, totals)]
    ml_only_pct = [m / t * 100 if t > 0 else 0 for m, t in zip(ml_only_vals, totals)]
    sur_only_pct = [s / t * 100 if t > 0 else 0 for s, t in zip(sur_only_vals, totals)]
    neither_pct = [n / t * 100 if t > 0 else 0 for n, t in zip(neither_vals, totals)]

    x = np.arange(len(attack_types))
    width = 0.6

    fig, ax = plt.subplots(figsize=(max(10, len(attack_types) * 1.5), 6))

    ax.bar(x, both_pct, width, label="Both detect",
           color=COLORS["both"], alpha=0.85)
    ax.bar(x, ml_only_pct, width, bottom=both_pct,
           label="ML only", color=COLORS["ml_only"], alpha=0.85)
    bottoms_2 = [b + m for b, m in zip(both_pct, ml_only_pct)]
    ax.bar(x, sur_only_pct, width, bottom=bottoms_2,
           label="Suricata only", color=COLORS["suricata_only"], alpha=0.85)
    bottoms_3 = [b + s for b, s in zip(bottoms_2, sur_only_pct)]
    ax.bar(x, neither_pct, width, bottom=bottoms_3,
           label="Neither", color=COLORS["neither"], alpha=0.85)

    # Add count annotations
    for i, (a, t) in enumerate(zip(attack_types, totals)):
        ax.text(i, 102, f"n={t}", ha="center", va="bottom", fontsize=8, color="#666")

    ax.set_xlabel("Attack Type", fontsize=12)
    ax.set_ylabel("Percentage of Flows (%)", fontsize=12)
    ax.set_title("Detection Overlap: Which Detector Catches What?", fontsize=14)
    ax.set_xticks(x)
    ax.set_xticklabels(attack_types, rotation=30, ha="right")
    ax.legend(loc="upper right", fontsize=9)
    ax.set_ylim(0, 115)
    ax.grid(axis="y", alpha=0.3)
    plt.tight_layout()

    fig.savefig(str(output_path), dpi=150, bbox_inches="tight")
    plt.close(fig)
    logger.info(f"Saved overlap chart to {output_path}")


def plot_false_positives(
    fp_analysis: dict,
    output_path: str | Path,
):
    """Side-by-side bars showing FP rate on benign flows.

    Args:
        fp_analysis: Dict from comparison.false_positive_analysis().
        output_path: Path to save the chart.
    """
    detectors = ["ML (XGBoost)", "Suricata (ET Rules)", "Combined"]
    fpr_values = [
        fp_analysis["ml_fpr"],
        fp_analysis["suricata_fpr"],
        fp_analysis["combined_fpr"],
    ]
    fp_counts = [
        fp_analysis["ml_fp"],
        fp_analysis.get("suricata_security_fp", fp_analysis.get("suricata_fp", 0)),
        fp_analysis["combined_fp"],
    ]
    colors = [COLORS["ml"], COLORS["suricata"], COLORS["combined"]]

    fig, ax = plt.subplots(figsize=(8, 5))
    x = np.arange(len(detectors))
    bars = ax.bar(x, fpr_values, 0.5, color=colors, alpha=0.85)

    for bar, fpr, count in zip(bars, fpr_values, fp_counts):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.005,
                f"{fpr:.3f}\n({count} FPs)", ha="center", va="bottom", fontsize=10)

    ax.set_xlabel("Detector", fontsize=12)
    ax.set_ylabel("False Positive Rate", fontsize=12)
    ax.set_title(
        f"False Positive Rate on Benign Flows (n={fp_analysis['n_benign']})",
        fontsize=14,
    )
    ax.set_xticks(x)
    ax.set_xticklabels(detectors, fontsize=11)
    ax.set_ylim(0, max(fpr_values) * 1.3 + 0.01)
    ax.grid(axis="y", alpha=0.3)
    plt.tight_layout()

    fig.savefig(str(output_path), dpi=150, bbox_inches="tight")
    plt.close(fig)
    logger.info(f"Saved false positive chart to {output_path}")


def generate_all_charts(
    metrics: dict,
    output_dir: str | Path,
):
    """Generate all comparison charts from the metrics dict.

    Args:
        metrics: Full metrics dict from comparison.build_comparison_metrics().
        output_dir: Directory to save chart PNGs.
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    if "per_attack_type" in metrics:
        plot_detection_by_attack(
            metrics["per_attack_type"],
            output_dir / "detection_by_attack.png",
        )
        plot_overlap(
            metrics["per_attack_type"],
            output_dir / "overlap.png",
        )

    if "false_positive_analysis" in metrics:
        plot_false_positives(
            metrics["false_positive_analysis"],
            output_dir / "false_positives.png",
        )
