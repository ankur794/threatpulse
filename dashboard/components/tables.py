"""Table components for the dashboard."""

import streamlit as st
import pandas as pd

from dashboard.styles.theme import SEVERITY_COLORS


def detection_table(results: pd.DataFrame, page_size: int = 20):
    """Render sortable detection results table."""
    display_cols = [
        "flow_id", "timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
        "predicted_label", "severity", "risk_score", "anomaly_score",
        "classification_confidence", "intel_score",
    ]
    available = [c for c in display_cols if c in results.columns]
    df = results[available].copy()

    if "risk_score" in df.columns:
        df = df.sort_values("risk_score", ascending=False)
    if "risk_score" in df.columns:
        df["risk_score"] = df["risk_score"].round(1)
    if "anomaly_score" in df.columns:
        df["anomaly_score"] = df["anomaly_score"].round(3)
    if "classification_confidence" in df.columns:
        df["classification_confidence"] = df["classification_confidence"].round(3)

    st.dataframe(
        df.head(page_size),
        use_container_width=True,
        hide_index=True,
        column_config={
            "risk_score": st.column_config.ProgressColumn(
                "Risk Score", min_value=0, max_value=100, format="%.1f",
            ),
        },
    )


def alert_table(alerts: list, page_size: int = 20):
    """Render alerts table."""
    if not alerts:
        st.info("No alerts generated.")
        return

    rows = []
    for a in alerts[:page_size]:
        rows.append({
            "Alert ID": a.alert_id,
            "Time": a.timestamp.strftime("%Y-%m-%d %H:%M:%S") if hasattr(a.timestamp, "strftime") else str(a.timestamp),
            "Source IP": a.src_ip,
            "Target IP": a.dst_ip,
            "Severity": a.severity,
            "Risk Score": a.risk_score,
            "Attack Type": a.attack_type,
            "Description": a.description,
        })

    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
