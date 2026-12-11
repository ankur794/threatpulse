"""Reports page — PDF report generation and download."""

import streamlit as st
import pandas as pd
from datetime import datetime


def render(results: pd.DataFrame):
    st.title("Incident Reports")

    st.markdown("Generate PDF incident reports for detected threats.")

    col1, col2 = st.columns(2)

    with col1:
        report_type = st.selectbox("Report Type", [
            "Executive Summary",
            "Full Incident Report",
            "Top Threats Report",
        ])

    with col2:
        if "severity" in results.columns:
            severity_filter = st.multiselect(
                "Include Severities",
                ["Critical", "High", "Medium", "Low", "Info"],
                default=["Critical", "High", "Medium"],
            )
        else:
            severity_filter = []

    include_charts = st.checkbox("Include charts in report", value=True)
    include_recommendations = st.checkbox("Include recommendations", value=True)

    if st.button("Generate Report", type="primary"):
        with st.spinner("Generating PDF report..."):
            try:
                from src.reporting.pdf_generator import ReportGenerator

                filtered = results
                if severity_filter and "severity" in results.columns:
                    filtered = results[results["severity"].isin(severity_filter)]

                generator = ReportGenerator()

                if report_type == "Executive Summary":
                    pdf_bytes = generator.executive_summary(filtered)
                elif report_type == "Full Incident Report":
                    pdf_bytes = generator.full_incident_report(filtered)
                else:
                    pdf_bytes = generator.top_threats_report(filtered)

                filename = f"threatpulse_{report_type.lower().replace(' ', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"

                st.download_button(
                    label="Download PDF Report",
                    data=pdf_bytes,
                    file_name=filename,
                    mime="application/pdf",
                )
                st.success(f"Report generated: {filename}")

            except Exception as e:
                st.error(f"Report generation failed: {e}")

    # Preview section
    st.divider()
    st.subheader("Report Preview")

    if "severity" in results.columns and "predicted_label" in results.columns:
        attacks = results[results["predicted_label"] != "Benign"]
        if severity_filter:
            attacks = attacks[attacks["severity"].isin(severity_filter)]

        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric("Incidents in Report", len(attacks))
        with col2:
            st.metric("Critical", (attacks["severity"] == "Critical").sum() if len(attacks) > 0 else 0)
        with col3:
            st.metric("Unique Source IPs", attacks["src_ip"].nunique() if len(attacks) > 0 else 0)

        if not attacks.empty:
            st.dataframe(
                attacks[["src_ip", "dst_ip", "predicted_label", "severity", "risk_score"]]
                .sort_values("risk_score", ascending=False)
                .head(20),
                use_container_width=True,
                hide_index=True,
            )
