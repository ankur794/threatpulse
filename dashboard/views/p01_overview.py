"""Overview page — KPI cards, threat timeline, severity donut, top IPs."""

import streamlit as st
import pandas as pd

from dashboard.components.kpi_cards import render_kpi_row
from dashboard.components.charts import severity_donut, attack_type_bar, threat_timeline, top_ips_table
from dashboard.components.filters import apply_all_filters


def render(results: pd.DataFrame):
    st.title("Threat Overview")

    filtered = apply_all_filters(results)

    # KPI row
    render_kpi_row(filtered)

    st.divider()

    # Timeline
    st.plotly_chart(threat_timeline(filtered), use_container_width=True)

    # Charts row
    col1, col2 = st.columns(2)
    with col1:
        st.plotly_chart(severity_donut(filtered), use_container_width=True)
    with col2:
        st.plotly_chart(attack_type_bar(filtered), use_container_width=True)

    # Top IPs
    st.subheader("Top Attacking IPs")
    top_ips = top_ips_table(filtered)
    if not top_ips.empty:
        st.dataframe(top_ips, use_container_width=True, hide_index=True)
    else:
        st.info("No attacks detected in filtered data.")
