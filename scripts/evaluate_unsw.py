#!/usr/bin/env python3
"""Evaluate ThreatPulse models on UNSW-NB15 test set and save results.

Outputs:
    docs/results/metrics.json        — accuracy, macro F1, per-class metrics
    docs/results/confusion_matrix.png — confusion matrix heatmap
    docs/results/anomaly_roc.png      — Isolation Forest ROC curve (normal vs attack)

This script reads the official UNSW-NB15 test set and uses models already
trained via `python scripts/train_models.py --data unsw`.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import (
    classification_report, confusion_matrix, accuracy_score,
    roc_curve, auc,
)
from loguru import logger

from config.settings import settings
from src.data_pipeline.unsw_loader import load_unsw_split, prepare_unsw_features
from src.data_pipeline.feature_engineering import encode_labels, scale_features
from models.model_registry import ModelRegistry

RESULTS_DIR = Path(settings.data.dir).parent / "docs" / "results"


def main():
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    registry = ModelRegistry()

    # Load trained models
    try:
        classifier = registry.load("threat_classifier")
        anomaly_detector = registry.load("anomaly_detector")
        scaler = registry.load("scaler")
        label_encoder = registry.load("label_encoder")
    except FileNotFoundError:
        logger.error("Models not found. Run `python scripts/train_models.py --data unsw` first.")
        sys.exit(1)

    label_names = list(label_encoder.classes_)
    logger.info(f"Classes: {label_names}")

    # Load UNSW-NB15 test set
    df_train = load_unsw_split("train")
    df_test = load_unsw_split("test")
    _, X_test_raw, feature_names, _, y_test_labels = prepare_unsw_features(df_train, df_test)

    # Encode and scale (using already-fitted scaler)
    y_test = label_encoder.transform(y_test_labels)
    X_test = scaler.transform(X_test_raw)

    # --- Classification evaluation ---
    logger.info("Evaluating classifier on UNSW-NB15 test set...")
    y_pred = classifier.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    report = classification_report(y_test, y_pred, target_names=label_names, output_dict=True)
    cm = confusion_matrix(y_test, y_pred)

    macro_f1 = report["macro avg"]["f1-score"]
    weighted_f1 = report["weighted avg"]["f1-score"]

    logger.info(f"Accuracy: {accuracy:.4f}")
    logger.info(f"Macro F1: {macro_f1:.4f}")
    logger.info(f"Weighted F1: {weighted_f1:.4f}")

    for cls in label_names:
        if cls in report:
            r = report[cls]
            logger.info(f"  {cls}: P={r['precision']:.3f} R={r['recall']:.3f} F1={r['f1-score']:.3f} support={r['support']}")

    # --- Anomaly detection evaluation (binary: Normal vs Attack) ---
    logger.info("Evaluating anomaly detector (Normal vs Attack)...")
    anomaly_scores = anomaly_detector.anomaly_scores(X_test)
    normal_idx = label_encoder.transform(["Normal"])[0]
    y_binary = (y_test != normal_idx).astype(int)  # 0=Normal, 1=Attack
    fpr, tpr, _ = roc_curve(y_binary, anomaly_scores)
    anomaly_auc = auc(fpr, tpr)
    logger.info(f"Anomaly detection ROC-AUC: {anomaly_auc:.4f}")

    # --- Save metrics.json ---
    metrics = {
        "data_source": "UNSW-NB15",
        "test_set_size": len(y_test),
        "accuracy": round(accuracy, 4),
        "macro_f1": round(macro_f1, 4),
        "weighted_f1": round(weighted_f1, 4),
        "anomaly_roc_auc": round(anomaly_auc, 4),
        "classes": label_names,
        "per_class": {},
    }
    for cls in label_names:
        if cls in report:
            r = report[cls]
            metrics["per_class"][cls] = {
                "precision": round(r["precision"], 4),
                "recall": round(r["recall"], 4),
                "f1": round(r["f1-score"], 4),
                "support": int(r["support"]),
            }

    metrics_path = RESULTS_DIR / "metrics.json"
    with open(metrics_path, "w") as f:
        json.dump(metrics, f, indent=2)
    logger.info(f"Saved metrics to {metrics_path}")

    # --- Save confusion matrix PNG ---
    fig, ax = plt.subplots(figsize=(10, 8))
    sns.heatmap(
        cm, annot=True, fmt="d", cmap="Blues",
        xticklabels=label_names, yticklabels=label_names,
        ax=ax, linewidths=0.5, linecolor="gray",
    )
    ax.set_xlabel("Predicted", fontsize=12)
    ax.set_ylabel("Actual", fontsize=12)
    ax.set_title(f"UNSW-NB15 Test Set Confusion Matrix\n"
                 f"Accuracy: {accuracy:.4f} | Macro F1: {macro_f1:.4f}", fontsize=13)
    plt.tight_layout()
    cm_path = RESULTS_DIR / "confusion_matrix.png"
    fig.savefig(cm_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    logger.info(f"Saved confusion matrix to {cm_path}")

    # --- Save anomaly ROC PNG ---
    fig, ax = plt.subplots(figsize=(8, 6))
    ax.plot(fpr, tpr, color="#2563eb", lw=2, label=f"IF ROC (AUC = {anomaly_auc:.3f})")
    ax.plot([0, 1], [0, 1], color="gray", lw=1, linestyle="--", label="Random")
    ax.set_xlabel("False Positive Rate", fontsize=12)
    ax.set_ylabel("True Positive Rate", fontsize=12)
    ax.set_title("Isolation Forest: Normal vs Attack (UNSW-NB15 Test Set)", fontsize=13)
    ax.legend(loc="lower right")
    ax.grid(True, alpha=0.3)
    plt.tight_layout()
    roc_path = RESULTS_DIR / "anomaly_roc.png"
    fig.savefig(roc_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    logger.info(f"Saved anomaly ROC to {roc_path}")

    # --- Print summary ---
    print("\n" + "=" * 60)
    print("UNSW-NB15 EVALUATION RESULTS")
    print("=" * 60)
    print(f"Test samples:     {len(y_test):,}")
    print(f"Accuracy:         {accuracy:.4f}")
    print(f"Macro F1:         {macro_f1:.4f}")
    print(f"Weighted F1:      {weighted_f1:.4f}")
    print(f"Anomaly ROC-AUC:  {anomaly_auc:.4f}")
    print("-" * 60)
    print(f"{'Class':<18} {'Prec':>6} {'Recall':>8} {'F1':>6} {'Support':>9}")
    print("-" * 60)
    for cls in label_names:
        if cls in report:
            r = report[cls]
            print(f"{cls:<18} {r['precision']:>6.3f} {r['recall']:>8.3f} {r['f1-score']:>6.3f} {int(r['support']):>9,}")
    print("=" * 60)
    print(f"\nResults saved to {RESULTS_DIR}/")


if __name__ == "__main__":
    main()
