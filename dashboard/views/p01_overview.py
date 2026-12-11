"""Overview page - KPI cards, threat timeline, severity donut, top IPs."""

import streamlit as st
import pandas as pd
from datetime import datetime

from dashboard.components.kpi_cards import render_kpi_row
from dashboard.components.charts import severity_donut, attack_type_bar, threat_timeline, top_ips_table
from dashboard.components.filters import apply_all_filters
from dashboard.styles.theme import SEVERITY_COLORS, COLORS


def render(results: pd.DataFrame):
    # Page header
    st.markdown("""
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;">
        <div>
            <h1 style="margin:0;padding:0;font-size:1.8rem;">Threat Overview</h1>
            <p style="color:#64748b;font-size:0.85rem;margin:4px 0 0 0;">
                Real-time network threat detection and risk analysis dashboard
            </p>
        </div>
        <div style="text-align:right;">
            <div style="color:#64748b;font-size:0.7rem;text-transform:uppercase;letter-spacing:0.1em;">Last Updated</div>
            <div style="color:#94a3b8;font-family:'JetBrains Mono',monospace;font-size:0.85rem;">""" + datetime.now().strftime('%Y-%m-%d %H:%M') + """</div>
        </div>
    </div>
    """, unsafe_allow_html=True)

    filtered = apply_all_filters(results)

    # KPI row
    render_kpi_row(filtered)
    st.markdown("<div style='height:24px'></div>", unsafe_allow_html=True)

    # Timeline
    st.plotly_chart(threat_timeline(filtered), use_container_width=True, key="timeline")

    # Charts row
    col1, col2 = st.columns(2)
    with col1:
        st.plotly_chart(severity_donut(filtered), use_container_width=True, key="donut")
    with col2:
        st.plotly_chart(attack_type_bar(filtered), use_container_width=True, key="bar")

    # Top IPs section
    st.markdown("<div style='height:16px'></div>", unsafe_allow_html=True)
    st.markdown("""
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:12px;">
        <div style="color:#e2e8f0;font-size:1.1rem;font-weight:600;">Top Threat Sources</div>
        <div style="flex:1;height:1px;background:linear-gradient(90deg, #1e293b, transparent);"></div>
    </div>
    """, unsafe_allow_html=True)

    top_ips = top_ips_table(filtered)
    if not top_ips.empty:
        st.dataframe(
            top_ips,
            use_container_width=True,
            hide_index=True,
            column_config={
                "src_ip": st.column_config.TextColumn("Source IP", width="medium"),
                "attack_count": st.column_config.NumberColumn("Attacks", format="%d"),
                "avg_risk": st.column_config.ProgressColumn("Avg Risk", min_value=0, max_value=100, format="%.1f"),
                "attack_types": st.column_config.TextColumn("Attack Types", width="large"),
            },
        )
    else:
        st.info("No attacks detected in filtered data.")
