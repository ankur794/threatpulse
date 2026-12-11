"""Detections page — sortable table + detail drilldown."""

import streamlit as st
import pandas as pd

from dashboard.components.tables import detection_table
from dashboard.components.charts import risk_score_histogram
from dashboard.components.filters import apply_all_filters
from dashboard.styles.theme import SEVERITY_COLORS


def render(results: pd.DataFrame):
    st.title("Detection Results")

    filtered = apply_all_filters(results)

    # Risk score distribution
    st.plotly_chart(risk_score_histogram(filtered), use_container_width=True)

    st.divider()

    # Detection table
    st.subheader(f"Detections ({len(filtered):,} flows)")
    detection_table(filtered, page_size=50)

    # Detail drilldown
    st.divider()
    st.subheader("Detection Detail")

    if "flow_id" in filtered.columns and len(filtered) > 0:
        flow_ids = filtered.sort_values("risk_score", ascending=False)["flow_id"].head(50).tolist()
        selected_id = st.selectbox("Select Flow ID", flow_ids)

        if selected_id:
            row = filtered[filtered["flow_id"] == selected_id].iloc[0]
            col1, col2, col3 = st.columns(3)

            with col1:
                st.markdown("**Flow Info**")
                st.write(f"Source: `{row.get('src_ip', 'N/A')}:{row.get('src_port', 'N/A')}`")
                st.write(f"Destination: `{row.get('dst_ip', 'N/A')}:{row.get('dst_port', 'N/A')}`")
                st.write(f"Protocol: `{row.get('protocol', 'N/A')}`")
                st.write(f"Duration: `{row.get('duration', 'N/A')}s`")

            with col2:
                st.markdown("**Risk Breakdown**")
                severity = row.get("severity", "Info")
                color = SEVERITY_COLORS.get(severity, "#6b7280")
                st.markdown(f"Severity: <span style='color:{color};font-weight:bold'>{severity}</span>",
                            unsafe_allow_html=True)
                st.write(f"Risk Score: **{row.get('risk_score', 0):.1f}**")
                st.write(f"Anomaly Score: `{row.get('anomaly_score', 0):.3f}`")
                st.write(f"Classification Confidence: `{row.get('classification_confidence', 0):.3f}`")
                st.write(f"Intel Score: `{row.get('intel_score', 0):.3f}`")

            with col3:
                st.markdown("**Classification**")
                st.write(f"Predicted: **{row.get('predicted_label', 'N/A')}**")
                if "label" in row:
                    st.write(f"True Label: `{row.get('label', 'N/A')}`")
                st.write(f"Fwd Packets: `{row.get('total_fwd_packets', 0)}`")
                st.write(f"Bwd Packets: `{row.get('total_bwd_packets', 0)}`")
                st.write(f"Total Bytes: `{row.get('total_fwd_bytes', 0) + row.get('total_bwd_bytes', 0)}`")
    else:
        st.info("No detection results available.")
