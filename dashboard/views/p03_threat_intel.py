"""Threat Intel page — IP lookup, pulse feed, threat geo map."""

import streamlit as st
import pandas as pd
import plotly.express as px

from dashboard.styles.theme import COLORS, PLOTLY_TEMPLATE


def render(results: pd.DataFrame):
    st.title("Threat Intelligence")

    # IP Lookup
    st.subheader("IP Lookup")
    col1, col2 = st.columns([1, 2])

    with col1:
        ip_input = st.text_input("Enter IP address", value="185.220.101.42")
        lookup_btn = st.button("Lookup", type="primary")

    if lookup_btn and ip_input:
        try:
            from src.threat_intel.threat_correlator import ThreatCorrelator
            correlator = ThreatCorrelator()
            intel = correlator.lookup(ip_input)

            with col2:
                if intel["pulse_count"] > 0:
                    st.error(f"**Threat Match Found** — {intel['pulse_count']} pulses")
                    st.write(f"Threat Score: **{intel['threat_score']}**/100")
                    st.write(f"Tags: {', '.join(intel['tags'])}")
                    st.write(f"Countries: {', '.join(intel['countries'])}")
                    st.write(f"Source: {intel['source']}")
                    if intel.get("pulse_names"):
                        st.write("**Matching Pulses:**")
                        for name in intel["pulse_names"][:5]:
                            st.write(f"  - {name}")
                else:
                    st.success("No threat intelligence found for this IP.")
        except Exception as e:
            st.error(f"Lookup failed: {e}")

    st.divider()

    # Threat feed from known threats
    st.subheader("Known Threat IPs")
    try:
        from src.threat_intel.threat_correlator import ThreatCorrelator
        correlator = ThreatCorrelator()
        threats = correlator.get_all_threats()
        if threats:
            df_threats = pd.DataFrame(threats)
            display_cols = ["ip", "pulse_count", "threat_score", "tags", "countries", "source"]
            available = [c for c in display_cols if c in df_threats.columns]
            df_threats["tags"] = df_threats["tags"].apply(
                lambda x: ", ".join(x) if isinstance(x, list) else str(x)
            )
            df_threats["countries"] = df_threats["countries"].apply(
                lambda x: ", ".join(x) if isinstance(x, list) else str(x)
            )
            st.dataframe(
                df_threats[available].sort_values("threat_score", ascending=False),
                use_container_width=True, hide_index=True,
            )
        else:
            st.info("No threat data available. Configure OTX API key or use demo data.")
    except Exception as e:
        st.warning(f"Could not load threat data: {e}")

    st.divider()

    # Threat geo map (using attack source IPs)
    st.subheader("Attack Source Distribution")
    if "src_ip" in results.columns and "predicted_label" in results.columns:
        attacks = results[results["predicted_label"] != "Benign"]
        if not attacks.empty:
            ip_counts = attacks["src_ip"].value_counts().head(20).reset_index()
            ip_counts.columns = ["ip", "count"]
            fig = px.bar(
                ip_counts, x="ip", y="count",
                color="count", color_continuous_scale="Reds",
                title="Top Attack Source IPs",
            )
            fig.update_layout(**PLOTLY_TEMPLATE["layout"])
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No attacks detected.")
