#!/usr/bin/env python3
"""Cross-dataset generalisation experiment: UNSW-NB15 vs CIC-IDS2017.

Runs 4 experiments x 2 modes (binary + multi-class) = 8 total:
  a) In-domain UNSW:   train UNSW, test UNSW
  b) Cross UNSW->CIC:  train UNSW, test CIC
  c) Reverse CIC->UNSW: train CIC, test UNSW
  d) In-domain CIC:    train CIC, test CIC

Outputs:
  docs/results/cross_dataset/metrics.json
  docs/results/cross_dataset/binary_comparison.png
  docs/results/cross_dataset/multiclass_comparison.png
  docs/results/cross_dataset/feature_distributions.png
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import (
    accuracy_score, precision_recall_fscore_support, roc_auc_score,
    confusion_matrix,
)
from loguru import logger

from config.settings import settings
from src.data_pipeline.unsw_loader import load_unsw_split, unsw_available
from src.data_pipeline.cic_loader import load_cic_sample, cic_available, cic_train_test_split
from src.data_pipeline.feature_alignment import (
    SHARED_FEATURE_NAMES, MULTI_CLASS_NAMES,
    align_unsw, align_cic,
    prepare_aligned_features,
)
from src.data_pipeline.feature_engineering import scale_features, compute_balanced_weights
from models.anomaly_detector import AnomalyDetector
from models.threat_classifier import ThreatClassifier

RESULTS_DIR = Path(settings.data.dir).parent / "docs" / "results" / "cross_dataset"

EXPERIMENTS = [
    {"id": "in_domain_unsw", "name": "In-domain UNSW", "train": "unsw", "test": "unsw"},
    {"id": "cross_unsw_to_cic", "name": "Cross: UNSW->CIC", "train": "unsw", "test": "cic"},
    {"id": "cross_cic_to_unsw", "name": "Reverse: CIC->UNSW", "train": "cic", "test": "unsw"},
    {"id": "in_domain_cic", "name": "In-domain CIC", "train": "cic", "test": "cic"},
]


def _evaluate(y_true, y_pred, y_proba, n_classes):
    """Compute evaluation metrics."""
    accuracy = accuracy_score(y_true, y_pred)
    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, average=None, zero_division=0,
    )
    macro_p, macro_r, macro_f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="macro", zero_division=0,
    )
    weighted_p, weighted_r, weighted_f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="weighted", zero_division=0,
    )

    # ROC-AUC
    try:
        if n_classes == 2:
            roc = roc_auc_score(y_true, y_proba[:, 1])
        else:
            roc = roc_auc_score(y_true, y_proba, multi_class="ovr", average="macro")
    except ValueError:
        roc = float("nan")

    # FPR (false positive rate for the normal class)
    cm = confusion_matrix(y_true, y_pred)
    if cm.shape[0] >= 2:
        # Normal is class 0 in both binary and multi
        fp = cm[:, 0].sum() - cm[0, 0]
        tn = cm[0, 0]
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    else:
        fpr = 0.0

    return {
        "accuracy": round(float(accuracy), 4),
        "macro_f1": round(float(macro_f1), 4),
        "weighted_f1": round(float(weighted_f1), 4),
        "roc_auc": round(float(roc), 4) if not np.isnan(roc) else None,
        "fpr": round(float(fpr), 4),
        "per_class": {
            str(i): {
                "precision": round(float(precision[i]), 4),
                "recall": round(float(recall[i]), 4),
                "f1": round(float(f1[i]), 4),
                "support": int(support[i]),
            }
            for i in range(len(precision))
        },
        "confusion_matrix": cm.tolist(),
    }


def _run_experiment(exp, df_unsw_train, df_unsw_test, df_cic_train, df_cic_test, mode):
    """Run a single experiment."""
    logger.info(f"--- {exp['name']} ({mode}) ---")

    # Select dataframes
    train_map = {"unsw": df_unsw_train, "cic": df_cic_train}
    test_map = {"unsw": df_unsw_test, "cic": df_cic_test}

    df_train = train_map[exp["train"]]
    df_test = test_map[exp["test"]]

    # Align features and labels
    X_train, X_test, feature_names, y_train, y_test = prepare_aligned_features(
        df_train, df_test, exp["train"], exp["test"], mode,
    )

    if len(X_train) == 0 or len(X_test) == 0:
        logger.warning(f"Skipping {exp['name']} ({mode}): empty train or test set")
        return None

    # Scale features (fit on train only)
    X_train_scaled, X_test_scaled, _ = scale_features(X_train, X_test)

    n_classes = 2 if mode == "binary" else len(MULTI_CLASS_NAMES)

    # Train anomaly detector on Normal-only data
    normal_mask = y_train == 0
    if normal_mask.sum() > 0:
        anomaly = AnomalyDetector()
        anomaly.fit(X_train_scaled[normal_mask])

    # Train classifier with balanced weights
    weights = compute_balanced_weights(y_train)
    classifier = ThreatClassifier(n_classes=n_classes)
    classifier.fit(X_train_scaled, y_train, feature_names=feature_names, sample_weight=weights)

    # Predict
    y_proba = classifier.predict_proba(X_test_scaled)
    y_pred = classifier.predict(X_test_scaled)
    # XGBoost multi:softprob with num_class=2 returns 2D from predict()
    if y_pred.ndim == 2:
        y_pred = y_pred.argmax(axis=1)

    # Evaluate
    metrics = _evaluate(y_test, y_pred, y_proba, n_classes)
    metrics["train_size"] = int(len(X_train))
    metrics["test_size"] = int(len(X_test))

    logger.info(f"  Accuracy: {metrics['accuracy']:.4f} | Macro F1: {metrics['macro_f1']:.4f} | "
                f"ROC-AUC: {metrics.get('roc_auc', 'N/A')}")
    return metrics


def _plot_comparison(results, mode, output_path):
    """Plot grouped bar chart comparing experiments."""
    exp_ids = [e["id"] for e in EXPERIMENTS]
    exp_names = [e["name"] for e in EXPERIMENTS]

    metrics_to_plot = ["accuracy", "macro_f1", "roc_auc"]
    metric_labels = ["Accuracy", "Macro F1", "ROC-AUC"]

    x = np.arange(len(exp_ids))
    width = 0.25

    fig, ax = plt.subplots(figsize=(12, 6))
    colors = ["#2563eb", "#16a34a", "#dc2626"]

    for i, (metric, label, color) in enumerate(zip(metrics_to_plot, metric_labels, colors)):
        values = []
        for eid in exp_ids:
            r = results.get(eid)
            if r is not None and r.get(metric) is not None:
                values.append(r[metric])
            else:
                values.append(0)
        bars = ax.bar(x + i * width, values, width, label=label, color=color, alpha=0.85)
        for bar, val in zip(bars, values):
            if val > 0:
                ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.01,
                        f"{val:.3f}", ha="center", va="bottom", fontsize=8)

    ax.set_xlabel("Experiment")
    ax.set_ylabel("Score")
    ax.set_title(f"Cross-Dataset Generalisation - {mode.title()} Classification")
    ax.set_xticks(x + width)
    ax.set_xticklabels(exp_names, rotation=15, ha="right")
    ax.legend()
    ax.set_ylim(0, 1.15)
    ax.grid(axis="y", alpha=0.3)
    plt.tight_layout()
    fig.savefig(output_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    logger.info(f"Saved comparison chart to {output_path}")


def _plot_feature_distributions(df_unsw_train, df_cic_sample, output_path):
    """Plot histograms comparing key features between datasets."""
    unsw_aligned = align_unsw(df_unsw_train)
    cic_aligned = align_cic(df_cic_sample)

    # Pick 4 key features to show distribution shift
    features_to_plot = ["duration_s", "fwd_bytes", "fwd_iat_mean_ms", "fwd_pkt_len_mean"]

    fig, axes = plt.subplots(2, 2, figsize=(14, 10))

    for idx, (feat, ax) in enumerate(zip(features_to_plot, axes.flat)):
        unsw_vals = unsw_aligned[feat].clip(upper=unsw_aligned[feat].quantile(0.99))
        cic_vals = cic_aligned[feat].clip(upper=cic_aligned[feat].quantile(0.99))

        ax.hist(unsw_vals, bins=50, alpha=0.6, label="UNSW-NB15", color="#2563eb", density=True)
        ax.hist(cic_vals, bins=50, alpha=0.6, label="CIC-IDS2017", color="#dc2626", density=True)
        ax.set_title(feat, fontsize=12)
        ax.legend(fontsize=9)
        ax.set_ylabel("Density")
        ax.grid(alpha=0.3)

    fig.suptitle("Feature Distribution Comparison (evidence for distribution shift)",
                 fontsize=14, fontweight="bold")
    plt.tight_layout()
    fig.savefig(output_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    logger.info(f"Saved feature distribution chart to {output_path}")


def main():
    # Check data availability
    if not unsw_available():
        logger.error("UNSW-NB15 dataset not found. Download it first.")
        sys.exit(1)
    if not cic_available():
        logger.error("CIC-IDS2017 dataset not found. Download it first.")
        sys.exit(1)

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    # Load datasets
    logger.info("Loading UNSW-NB15...")
    df_unsw_train = load_unsw_split("train")
    df_unsw_test = load_unsw_split("test")

    logger.info("Loading CIC-IDS2017 (stratified sample)...")
    df_cic_full = load_cic_sample(n=200_000, seed=42)
    df_cic_train, df_cic_test = cic_train_test_split(df_cic_full, test_size=0.3, seed=42)

    logger.info(f"UNSW train: {len(df_unsw_train)}, UNSW test: {len(df_unsw_test)}")
    logger.info(f"CIC train: {len(df_cic_train)}, CIC test: {len(df_cic_test)}")

    # Run all experiments
    all_results = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "shared_features": SHARED_FEATURE_NAMES,
        "n_shared_features": len(SHARED_FEATURE_NAMES),
        "unsw_train_size": len(df_unsw_train),
        "unsw_test_size": len(df_unsw_test),
        "cic_train_size": len(df_cic_train),
        "cic_test_size": len(df_cic_test),
    }

    for mode in ["binary", "multiclass"]:
        mode_key = mode
        all_results[mode_key] = {}

        for exp in EXPERIMENTS:
            m = "binary" if mode == "binary" else "multi"
            result = _run_experiment(
                exp, df_unsw_train, df_unsw_test, df_cic_train, df_cic_test, m,
            )
            if result is not None:
                all_results[mode_key][exp["id"]] = result

        # Plot comparison chart
        chart_path = RESULTS_DIR / f"{mode}_comparison.png"
        _plot_comparison(all_results[mode_key], mode, chart_path)

    # Feature distribution chart
    _plot_feature_distributions(
        df_unsw_train, df_cic_full,
        RESULTS_DIR / "feature_distributions.png",
    )

    # Save metrics.json
    metrics_path = RESULTS_DIR / "metrics.json"
    with open(metrics_path, "w") as f:
        json.dump(all_results, f, indent=2)
    logger.info(f"Saved all metrics to {metrics_path}")

    # Print summary
    print("\n" + "=" * 70)
    print("CROSS-DATASET GENERALISATION RESULTS")
    print("=" * 70)
    for mode in ["binary", "multiclass"]:
        print(f"\n--- {mode.upper()} ---")
        print(f"{'Experiment':<25} {'Accuracy':>10} {'Macro F1':>10} {'ROC-AUC':>10}")
        print("-" * 55)
        for exp in EXPERIMENTS:
            r = all_results.get(mode, {}).get(exp["id"])
            if r:
                roc = f"{r['roc_auc']:.4f}" if r.get("roc_auc") else "N/A"
                print(f"{exp['name']:<25} {r['accuracy']:>10.4f} {r['macro_f1']:>10.4f} {roc:>10}")
    print("=" * 70)
    print(f"\nResults saved to {RESULTS_DIR}/")


if __name__ == "__main__":
    main()
