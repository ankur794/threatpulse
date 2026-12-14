"""Reports page - PDF report generation and download."""

import streamlit as st
import pandas as pd
from datetime import datetime


def render(results: pd.DataFrame):
    st.markdown("""
    <div style="margin-bottom:8px;">
        <h1 style="margin:0;font-size:1.8rem;">Incident Reports</h1>
        <p style="color:#64748b;font-size:0.85rem;margin:4px 0 0 0;">
            Generate professional PDF incident reports for stakeholders and compliance
        </p>
    </div>
    """, unsafe_allow_html=True)

    # Report config
    st.markdown("""
    <div style="display:flex;align-items:center;gap:10px;margin:20px 0 16px 0;">
        <div style="color:#e2e8f0;font-size:1.1rem;font-weight:600;">Report Configuration</div>
        <div style="flex:1;height:1px;background:linear-gradient(90deg, #1e293b, transparent);"></div>
    </div>
    """, unsafe_allow_html=True)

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

    col3, col4 = st.columns(2)
    with col3:
        include_charts = st.checkbox("Include charts in report", value=True)
    with col4:
        include_recommendations = st.checkbox("Include recommendations", value=True)

    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    if st.button("Generate Report", type="primary", use_container_width=False):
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
                    data=bytes(pdf_bytes),
                    file_name=filename,
                    mime="application/pdf",
                    use_container_width=True,
                )
                st.success(f"Report generated successfully: {filename}")
            except Exception as e:
                st.error(f"Report generation failed: {e}")

    # Preview section
    st.markdown("""
    <div style="display:flex;align-items:center;gap:10px;margin:28px 0 16px 0;">
        <div style="color:#e2e8f0;font-size:1.1rem;font-weight:600;">Report Preview</div>
        <div style="flex:1;height:1px;background:linear-gradient(90deg, #1e293b, transparent);"></div>
    </div>
    """, unsafe_allow_html=True)

    if "severity" in results.columns and "predicted_label" in results.columns:
        attacks = results[results["predicted_label"] != "Benign"]
        if severity_filter:
            attacks = attacks[attacks["severity"].isin(severity_filter)]

        # Preview KPIs
        c1, c2, c3, c4 = st.columns(4)
        with c1:
            st.metric("Incidents", f"{len(attacks):,}")
        with c2:
            st.metric("Critical", f"{(attacks['severity'] == 'Critical').sum() if len(attacks) > 0 else 0}")
        with c3:
            st.metric("Source IPs", f"{attacks['src_ip'].nunique() if len(attacks) > 0 else 0}")
        with c4:
            avg_risk = attacks["risk_score"].mean() if len(attacks) > 0 else 0
            st.metric("Avg Risk", f"{avg_risk:.1f}")

        if not attacks.empty:
            st.dataframe(
                attacks[["src_ip", "dst_ip", "predicted_label", "severity", "risk_score"]]
                .sort_values("risk_score", ascending=False)
                .head(20),
                use_container_width=True,
                hide_index=True,
                column_config={
                    "risk_score": st.column_config.ProgressColumn("Risk Score", min_value=0, max_value=100, format="%.1f"),
                },
            )
