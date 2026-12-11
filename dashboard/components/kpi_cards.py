"""Professional KPI card components."""

import streamlit as st
import pandas as pd


def _card_html(label: str, value: str, icon: str, color: str, subtitle: str = "") -> str:
    return f"""
    <div style="
        background: linear-gradient(145deg, #1a1f2e 0%, #151a28 100%);
        border: 1px solid rgba(30,41,59,0.8);
        border-left: 3px solid {color};
        border-radius: 12px;
        padding: 20px 24px;
        box-shadow: 0 4px 24px rgba(0,0,0,0.3), inset 0 1px 0 rgba(255,255,255,0.03);
        transition: all 0.3s ease;
        position: relative;
        overflow: hidden;
    ">
        <div style="position:absolute;top:12px;right:16px;font-size:1.8rem;opacity:0.15;">{icon}</div>
        <div style="color:#64748b;font-size:0.7rem;text-transform:uppercase;letter-spacing:0.1em;font-weight:600;">{label}</div>
        <div style="color:#f1f5f9;font-size:2rem;font-weight:700;font-family:'JetBrains Mono',monospace;margin:6px 0 2px 0;">{value}</div>
        <div style="color:{color};font-size:0.75rem;font-weight:500;">{subtitle}</div>
    </div>
    """


def render_kpi_row(results: pd.DataFrame):
    """Render professional KPI metric cards."""
    total = len(results)
    attacks = (results["predicted_label"] != "Benign").sum() if "predicted_label" in results.columns else 0
    critical = (results["severity"] == "Critical").sum() if "severity" in results.columns else 0
    high = (results["severity"] == "High").sum() if "severity" in results.columns else 0
    avg_risk = results["risk_score"].mean() if "risk_score" in results.columns else 0
    unique_ips = results["src_ip"].nunique() if "src_ip" in results.columns else 0

    cols = st.columns(5)
    with cols[0]:
        st.markdown(_card_html(
            "Network Flows Analyzed", f"{total:,}",
            "&#128202;", "#06b6d4", f"{unique_ips} unique source IPs"
        ), unsafe_allow_html=True)
    with cols[1]:
        st.markdown(_card_html(
            "Threats Detected", f"{attacks:,}",
            "&#9888;", "#f97316", f"{attacks/max(total,1)*100:.1f}% of total traffic"
        ), unsafe_allow_html=True)
    with cols[2]:
        st.markdown(_card_html(
            "Critical Severity", f"{critical:,}",
            "&#128308;", "#ef4444", "Immediate action required"
        ), unsafe_allow_html=True)
    with cols[3]:
        st.markdown(_card_html(
            "High Severity", f"{high:,}",
            "&#128992;", "#f97316", "Investigation recommended"
        ), unsafe_allow_html=True)
    with cols[4]:
        risk_color = "#ef4444" if avg_risk > 60 else "#f59e0b" if avg_risk > 35 else "#10b981"
        st.markdown(_card_html(
            "Mean Risk Score", f"{avg_risk:.1f}",
            "&#128200;", risk_color, "Composite 4-signal score"
        ), unsafe_allow_html=True)
