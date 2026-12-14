"""ML vs Rules (Suricata) comparison dashboard page.

Loads pre-computed results from docs/results/ml_vs_rules/metrics.json
and displays KPI cards, detection tables, overlap breakdown, and Plotly charts.
"""

import json
import streamlit as st
import plotly.graph_objects as go
from pathlib import Path

from dashboard.styles.theme import PLOTLY_TEMPLATE, COLORS

RESULTS_DIR = Path(__file__).resolve().parent.parent.parent / "docs" / "results" / "ml_vs_rules"


def _fmt_pct(value: float) -> str:
    """Format a ratio as percentage: 2 decimals if <1%, 1 decimal otherwise."""
    pct = value * 100
    if 0 < pct < 1:
        return f"{pct:.2f}%"
    return f"{pct:.1f}%"


def _fmt_count(n) -> str:
    """Format an integer with thousands separators."""
    return f"{int(n):,}"


def _apply_theme(fig: go.Figure, title: str = "") -> go.Figure:
    layout = dict(PLOTLY_TEMPLATE["layout"])
    layout.pop("title", None)
    fig.update_layout(**layout)
    if title:
        fig.update_layout(title=dict(text=title, font=dict(size=14, color=COLORS["text_secondary"])))
    return fig


def _chart_detection_by_attack(per_attack: dict) -> go.Figure:
    """Grouped bar chart: detection rate per attack type."""
    attack_types = [k for k in per_attack if k.upper() != "BENIGN"]
    if not attack_types:
        return go.Figure()

    ml_rates = [per_attack[a]["ml_recall"] for a in attack_types]
    sur_rates = [per_attack[a]["suricata_recall"] for a in attack_types]
    combined_rates = [per_attack[a]["combined_recall"] for a in attack_types]

    fig = go.Figure()
    fig.add_trace(go.Bar(
        name="ML (XGBoost)", x=attack_types, y=ml_rates,
        marker_color="#3b82f6", text=[_fmt_pct(v) for v in ml_rates],
        textposition="outside", textfont=dict(size=10),
    ))
    fig.add_trace(go.Bar(
        name="Suricata (ET Rules)", x=attack_types, y=sur_rates,
        marker_color="#ef4444", text=[_fmt_pct(v) for v in sur_rates],
        textposition="outside", textfont=dict(size=10),
    ))
    fig.add_trace(go.Bar(
        name="Combined", x=attack_types, y=combined_rates,
        marker_color="#10b981", text=[_fmt_pct(v) for v in combined_rates],
        textposition="outside", textfont=dict(size=10),
    ))

    _apply_theme(fig, "Detection Rate by Attack Type")
    fig.update_layout(
        barmode="group",
        yaxis=dict(range=[0, 1.15], tickformat=".0%"),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="center", x=0.5),
        height=400,
    )
    return fig


def _chart_overlap(per_attack: dict) -> go.Figure:
    """Stacked bar per attack type showing overlap breakdown."""
    attack_types = [k for k in per_attack if k.upper() != "BENIGN"]
    if not attack_types:
        return go.Figure()

    totals = [per_attack[a]["count"] for a in attack_types]
    both_pct = [per_attack[a]["both"] / t * 100 if t > 0 else 0 for a, t in zip(attack_types, totals)]
    ml_only_pct = [per_attack[a]["ml_only"] / t * 100 if t > 0 else 0 for a, t in zip(attack_types, totals)]
    sur_only_pct = [per_attack[a]["suricata_only"] / t * 100 if t > 0 else 0 for a, t in zip(attack_types, totals)]
    neither_pct = [per_attack[a]["neither"] / t * 100 if t > 0 else 0 for a, t in zip(attack_types, totals)]

    fig = go.Figure()
    for vals, name, color in [
        (both_pct, "Both detect", "#8b5cf6"),
        (ml_only_pct, "ML only", "#3b82f6"),
        (sur_only_pct, "Suricata only", "#ef4444"),
        (neither_pct, "Neither", "#64748b"),
    ]:
        fig.add_trace(go.Bar(
            name=name, x=attack_types, y=vals, marker_color=color,
            hovertemplate="%{x}: %{y:.1f}%<extra>" + name + "</extra>",
        ))

    # Add count annotations
    for i, (a, t) in enumerate(zip(attack_types, totals)):
        fig.add_annotation(x=a, y=102, text=f"n={t:,}", showarrow=False,
                           font=dict(size=10, color=COLORS["text_secondary"]))

    _apply_theme(fig, "Detection Overlap: Which Detector Catches What?")
    fig.update_layout(
        barmode="stack",
        yaxis=dict(range=[0, 115], title="Percentage of Flows (%)"),
        legend=dict(orientation="h", yanchor="top", y=-0.12, xanchor="center", x=0.5),
        height=420,
        margin=dict(t=50, b=90),
    )
    return fig


def _chart_false_positives(fp: dict) -> go.Figure:
    """Side-by-side bars showing FP rate on benign flows."""
    detectors = ["ML (XGBoost)", "Suricata (ET Rules)", "Combined"]
    fpr_values = [fp["ml_fpr"], fp["suricata_fpr"], fp["combined_fpr"]]
    fp_counts = [
        fp["ml_fp"],
        fp.get("suricata_security_fp", fp.get("suricata_fp", 0)),
        fp["combined_fp"],
    ]
    colors = ["#3b82f6", "#ef4444", "#10b981"]

    fig = go.Figure(go.Bar(
        x=detectors, y=fpr_values,
        marker_color=colors,
        text=[f"{_fmt_pct(v)}\n({_fmt_count(c)} FPs)" for v, c in zip(fpr_values, fp_counts)],
        textposition="outside",
        textfont=dict(size=11),
    ))

    _apply_theme(fig, f"False Positive Rate on Benign Flows (n={fp['n_benign']:,})")
    fig.update_layout(
        yaxis=dict(range=[0, max(fpr_values) * 1.3 + 0.005], tickformat=".2%"),
        height=400,
    )
    return fig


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
    st.caption(
        f"Test set: {_fmt_count(overall.get('test_set_size', 0))} flows "
        f"({_fmt_count(overall.get('n_attack_flows', 0))} attack, "
        f"{_fmt_count(overall.get('n_benign_flows', 0))} benign)"
    )

    col1, col2, col3 = st.columns(3)
    col1.metric(
        "ML Attack Recall",
        _fmt_pct(ml.get("attack_recall", 0)),
        help="Fraction of attack flows detected by ML",
    )
    col2.metric(
        "Suricata Attack Recall",
        _fmt_pct(sur.get("attack_recall", 0)),
        help="Fraction of attack flows with matching Suricata ET alerts",
    )
    col3.metric(
        "Combined Attack Recall",
        _fmt_pct(comb.get("attack_recall", 0)),
        help="Fraction of attack flows detected by either ML or Suricata",
    )

    col4, col5, col6 = st.columns(3)
    col4.metric("ML FPR", _fmt_pct(ml.get("fpr", 0)), help="False positive rate on benign flows")
    col5.metric("Suricata FPR", _fmt_pct(sur.get("fpr", 0)))
    col6.metric("Combined FPR", _fmt_pct(comb.get("fpr", 0)))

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
                "Count": _fmt_count(m["count"]),
                "ML Recall": _fmt_pct(m["ml_recall"]),
                "Suricata Recall": _fmt_pct(m["suricata_recall"]),
                "Combined Recall": _fmt_pct(m["combined_recall"]),
                "Both Detect": _fmt_count(m["both"]),
                "ML Only": _fmt_count(m["ml_only"]),
                "Suricata Only": _fmt_count(m["suricata_only"]),
                "Neither": _fmt_count(m["neither"]),
            })

        st.dataframe(rows, use_container_width=True, hide_index=True)

    # ------------------------------------------------------------------
    # Plotly Charts (dark theme, replaces matplotlib PNGs)
    # ------------------------------------------------------------------
    st.markdown("### Comparison Charts")

    if per_attack:
        st.plotly_chart(_chart_detection_by_attack(per_attack), use_container_width=True)
        st.plotly_chart(_chart_overlap(per_attack), use_container_width=True)

    fp = metrics.get("false_positive_analysis", {})
    if fp:
        st.plotly_chart(_chart_false_positives(fp), use_container_width=True)

    # ------------------------------------------------------------------
    # False Positive Analysis
    # ------------------------------------------------------------------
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
    # Pipeline Validation (anomaly coverage + timestamp checks)
    # ------------------------------------------------------------------
    validation = metrics.get("validation", {})
    anomaly_cov = validation.get("anomaly_coverage", {})
    ts_checks = validation.get("timestamp_checks", {})

    if anomaly_cov or ts_checks:
        st.markdown("### Pipeline Validation")
        st.caption("Full-Friday data (702,713 flows) -- not limited to the 30% test set.")

        if anomaly_cov:
            st.markdown("**Protocol-Anomaly Alert Coverage** (proves Suricata processed traffic)")
            cov_rows = []
            for label in ["DDoS", "PortScan", "Bot", "BENIGN"]:
                c = anomaly_cov.get(label)
                if c:
                    cov_rows.append({
                        "Label": label,
                        "Total Flows": _fmt_count(c["total_flows"]),
                        "Flows w/ Anomaly Alert": _fmt_count(c["flows_with_anomaly_alert"]),
                        "Coverage": _fmt_pct(c["anomaly_coverage_pct"]),
                    })
            if cov_rows:
                st.dataframe(cov_rows, use_container_width=True, hide_index=True)

        if ts_checks:
            st.markdown("**Timestamp Window Checks** (after 12-hour clock fix)")
            ts_rows = []
            for label in ["PortScan", "DDoS", "Bot"]:
                c = ts_checks.get(label)
                if c and "in_window" in c:
                    ts_rows.append({
                        "Label": label,
                        "Documented Window": c["window"],
                        "In Window": f"{_fmt_count(c['in_window'])} / {_fmt_count(c['count'])}",
                        "Coverage": _fmt_pct(c["in_window_pct"]),
                    })
            if ts_rows:
                st.dataframe(ts_rows, use_container_width=True, hide_index=True)

    # ------------------------------------------------------------------
    # Match Stats
    # ------------------------------------------------------------------
    ms = metrics.get("match_stats", {})
    if ms:
        st.markdown("### Suricata Alert Matching")
        ab = ms.get("alert_breakdown", {})
        st.markdown(
            f"- **Total alerts:** {_fmt_count(ms.get('total_alerts', 0))}\n"
            f"- **Matched to flows:** {_fmt_count(ms.get('matched_alerts', 0))} "
            f"({_fmt_pct(ms.get('match_rate', 0))})\n"
            f"- **Security (ET) alerts:** {_fmt_count(ab.get('matched_security', 0))}"
            f" / {_fmt_count(ab.get('total_security', 0))} matched\n"
            f"- **Protocol anomaly alerts:** {_fmt_count(ab.get('matched_protocol_anomaly', 0))}"
            f" / {_fmt_count(ab.get('total_protocol_anomaly', 0))} matched\n"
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
        tc2.metric("Attack Recall", _fmt_pct(tm.get("attack_recall", 0)))
        tc3.metric("FPR", _fmt_pct(tm.get("fpr", 0)))

    # ------------------------------------------------------------------
    # Metadata
    # ------------------------------------------------------------------
    st.markdown("---")
    st.caption(
        f"Generated: {metrics.get('generated_at', 'unknown')} | "
        f"Dataset: {metrics.get('dataset', 'unknown')} | "
        f"Flows: {_fmt_count(metrics.get('n_friday_flows', 0))}"
    )
