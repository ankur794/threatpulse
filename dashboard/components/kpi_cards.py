"""KPI card components for the dashboard."""

import streamlit as st
import pandas as pd


def render_kpi_row(results: pd.DataFrame):
    """Render top-level KPI metric cards."""
    total = len(results)
    attacks = (results["predicted_label"] != "Benign").sum() if "predicted_label" in results.columns else 0
    critical = (results["severity"] == "Critical").sum() if "severity" in results.columns else 0
    high = (results["severity"] == "High").sum() if "severity" in results.columns else 0
    avg_risk = results["risk_score"].mean() if "risk_score" in results.columns else 0

    cols = st.columns(5)
    with cols[0]:
        st.metric("Total Flows", f"{total:,}")
    with cols[1]:
        st.metric("Attacks Detected", f"{attacks:,}", delta=f"{attacks/max(total,1)*100:.1f}%")
    with cols[2]:
        st.metric("Critical Alerts", f"{critical:,}")
    with cols[3]:
        st.metric("High Alerts", f"{high:,}")
    with cols[4]:
        st.metric("Avg Risk Score", f"{avg_risk:.1f}")
