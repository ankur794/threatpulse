"""ML vs Rules (Suricata) comparison dashboard page.

Loads pre-computed results from docs/results/ml_vs_rules/metrics.json
and displays KPI cards, detection tables, overlap breakdown, and charts.
"""

import json
import streamlit as st
from pathlib import Path

RESULTS_DIR = Path(__file__).resolve().parent.parent.parent / "docs" / "results" / "ml_vs_rules"


def render(results):
    """Render the ML vs Rules comparison page."""
    st.title("ML vs Rules: Suricata Comparison")
    st.caption(
        "Compares ML-based detection (binary XGBoost) against Suricata signature rules "
        "on the same CIC-IDS2017 Friday flows. Combined detection shows what each approach "
        "uniquely catches."
    )

    metrics_path = RESULTS_DIR / "metrics.json"
    if not metrics_path.exists():
        st.info(
            "No ML vs Rules results found. To generate them:\n\n"
            "1. Download the CIC-IDS2017 Friday PCAP and GeneratedLabelledFlows\n"
            "2. Run Suricata: `bash scripts/run_suricata.sh`\n"
            "3. Run the experiment: `python scripts/run_ml_vs_rules.py`\n\n"
            "Or use: `make ml-vs-rules`"
        )
        return

    with open(metrics_path) as f:
        metrics = json.load(f)

    overall = metrics.get("overall", {})
    ml = overall.get("ml", {})
    sur = overall.get("suricata", {})
    comb = overall.get("combined", {})

    # ------------------------------------------------------------------
    # KPI Cards
    # ------------------------------------------------------------------
    st.markdown("### Detection Performance")

    col1, col2, col3 = st.columns(3)
    col1.metric(
        "ML Attack Recall",
        f"{ml.get('attack_recall', 0):.1%}",
        help="Fraction of attack flows detected by ML",
    )
    col2.metric(
        "Suricata Attack Recall",
        f"{sur.get('attack_recall', 0):.1%}",
        help="Fraction of attack flows with matching Suricata alerts",
    )
    col3.metric(
        "Combined Attack Recall",
        f"{comb.get('attack_recall', 0):.1%}",
        help="Fraction of attack flows detected by either ML or Suricata",
    )

    col4, col5, col6 = st.columns(3)
    col4.metric("ML FPR", f"{ml.get('fpr', 0):.1%}", help="False positive rate on benign flows")
    col5.metric("Suricata FPR", f"{sur.get('fpr', 0):.1%}")
    col6.metric("Combined FPR", f"{comb.get('fpr', 0):.1%}")

    extra1, extra2 = st.columns(2)
    extra1.metric("ML Accuracy", f"{ml.get('accuracy', 0):.4f}")
    if ml.get("roc_auc"):
        extra2.metric("ML ROC-AUC", f"{ml['roc_auc']:.4f}")

    # ------------------------------------------------------------------
    # Per-Attack Detection Table
    # ------------------------------------------------------------------
    per_attack = metrics.get("per_attack_type", {})
    if per_attack:
        st.markdown("### Detection by Attack Type")

        rows = []
        for attack_type, m in sorted(per_attack.items()):
            rows.append({
                "Attack Type": attack_type,
                "Count": m["count"],
                "ML Recall": f"{m['ml_recall']:.1%}",
                "Suricata Recall": f"{m['suricata_recall']:.1%}",
                "Combined Recall": f"{m['combined_recall']:.1%}",
                "Both Detect": m["both"],
                "ML Only": m["ml_only"],
                "Suricata Only": m["suricata_only"],
                "Neither": m["neither"],
            })

        st.dataframe(rows, use_container_width=True, hide_index=True)

    # ------------------------------------------------------------------
    # Charts
    # ------------------------------------------------------------------
    st.markdown("### Comparison Charts")

    chart_files = [
        ("detection_by_attack.png", "Detection Rate by Attack Type"),
        ("overlap.png", "Detection Overlap"),
        ("false_positives.png", "False Positive Rates"),
    ]

    for filename, caption in chart_files:
        chart_path = RESULTS_DIR / filename
        if chart_path.exists():
            st.image(str(chart_path), caption=caption, use_container_width=True)

    # ------------------------------------------------------------------
    # False Positive Analysis
    # ------------------------------------------------------------------
    fp = metrics.get("false_positive_analysis", {})
    if fp:
        st.markdown("### False Positive Analysis")

        col_a, col_b = st.columns(2)
        with col_a:
            st.markdown("**Top Security (ET) Signatures on Benign Flows**")
            sigs_benign = fp.get("top_security_sigs_on_benign", [])
            if sigs_benign:
                st.dataframe(sigs_benign, use_container_width=True, hide_index=True)
            else:
                st.write("No security-rule false positives on benign flows.")

        with col_b:
            st.markdown("**Top Security (ET) Signatures on Attack Flows**")
            sigs_attack = fp.get("top_security_sigs_on_attacks", [])
            if sigs_attack:
                st.dataframe(sigs_attack, use_container_width=True, hide_index=True)
            else:
                st.write("No security-rule detections on attack flows.")

        # Protocol anomaly noise
        anomaly_sigs = fp.get("top_anomaly_sigs_on_benign", [])
        if anomaly_sigs:
            with st.expander("Protocol Anomaly Noise (not used for detection metrics)"):
                st.caption(
                    "These SURICATA-prefixed alerts are decoder/stream events, "
                    "not security detections. They are excluded from recall and FPR."
                )
                st.dataframe(anomaly_sigs, use_container_width=True, hide_index=True)

    # ------------------------------------------------------------------
    # Match Stats
    # ------------------------------------------------------------------
    ms = metrics.get("match_stats", {})
    if ms:
        st.markdown("### Suricata Alert Matching")
        st.markdown(
            f"- **Total alerts:** {ms.get('total_alerts', '?')}\n"
            f"- **Matched to flows:** {ms.get('matched_alerts', '?')} "
            f"({ms.get('match_rate', 0):.1%})\n"
            f"- **Timezone offset:** +{ms.get('tz_offset_hours', '?')}h "
            f"(flow local time -> UTC)\n"
            f"- **Tolerance:** {ms.get('tolerance_seconds', '?')}s"
        )

    # ------------------------------------------------------------------
    # Temporal Experiment (stretch)
    # ------------------------------------------------------------------
    temporal = metrics.get("temporal_experiment")
    if temporal:
        st.markdown("### Temporal Split (Mon-Thu -> Friday)")
        st.caption(temporal.get("description", ""))
        tm = temporal.get("metrics", {})
        tc1, tc2, tc3 = st.columns(3)
        tc1.metric("Accuracy", f"{tm.get('accuracy', 0):.4f}")
        tc2.metric("Attack Recall", f"{tm.get('attack_recall', 0):.1%}")
        tc3.metric("FPR", f"{tm.get('fpr', 0):.1%}")

    # ------------------------------------------------------------------
    # Metadata
    # ------------------------------------------------------------------
    st.markdown("---")
    st.caption(
        f"Generated: {metrics.get('generated_at', 'unknown')} | "
        f"Dataset: {metrics.get('dataset', 'unknown')} | "
        f"Flows: {metrics.get('n_friday_flows', '?')}"
    )
