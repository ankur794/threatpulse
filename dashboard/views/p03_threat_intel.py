"""Threat Intel page - IP lookup, pulse feed, threat distribution."""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from dashboard.styles.theme import COLORS, PLOTLY_TEMPLATE, SEVERITY_COLORS, severity_badge_html


def render(results: pd.DataFrame):
    st.markdown("""
    <div style="margin-bottom:8px;">
        <h1 style="margin:0;font-size:1.8rem;">Threat Intelligence</h1>
        <p style="color:#64748b;font-size:0.85rem;margin:4px 0 0 0;">
            Correlate indicators with AlienVault OTX threat feeds and known malicious infrastructure
        </p>
    </div>
    """, unsafe_allow_html=True)

    # IP Lookup section
    st.markdown("""
    <div style="display:flex;align-items:center;gap:10px;margin:20px 0 12px 0;">
        <div style="color:#e2e8f0;font-size:1.1rem;font-weight:600;">IP Reputation Lookup</div>
        <div style="flex:1;height:1px;background:linear-gradient(90deg, #1e293b, transparent);"></div>
    </div>
    """, unsafe_allow_html=True)

    col1, col2 = st.columns([1, 2])

    with col1:
        ip_input = st.text_input("IP Address", value="185.220.101.42", label_visibility="collapsed",
                                  placeholder="Enter IP address...")
        lookup_btn = st.button("Lookup Reputation", type="primary", use_container_width=True)

    if lookup_btn and ip_input:
        try:
            from src.threat_intel.threat_correlator import ThreatCorrelator
            correlator = ThreatCorrelator()
            intel = correlator.lookup(ip_input)

            with col2:
                if intel["pulse_count"] > 0:
                    threat_pct = intel["threat_score"]
                    bar_color = "#ef4444" if threat_pct >= 70 else "#f97316" if threat_pct >= 40 else "#f59e0b"
                    tags_html = " ".join(
                        f'<span style="background:rgba(239,68,68,0.15);color:#fca5a5;padding:2px 8px;border-radius:4px;font-size:0.7rem;font-weight:500;margin-right:4px;">{t}</span>'
                        for t in intel["tags"][:6]
                    )
                    st.markdown(f"""
                    <div style="background:linear-gradient(145deg, #1a1f2e, #151a28);border:1px solid rgba(239,68,68,0.3);border-radius:12px;padding:20px;">
                        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
                            <div style="color:#fca5a5;font-weight:600;font-size:0.95rem;">THREAT DETECTED</div>
                            <div style="color:#ef4444;font-family:'JetBrains Mono',monospace;font-size:1.4rem;font-weight:700;">{threat_pct}/100</div>
                        </div>
                        <div style="background:#1e293b;border-radius:4px;height:6px;margin-bottom:16px;">
                            <div style="background:{bar_color};height:6px;border-radius:4px;width:{threat_pct}%;"></div>
                        </div>
                        <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px;margin-bottom:12px;">
                            <div><span style="color:#64748b;font-size:0.7rem;text-transform:uppercase;">Pulses</span><div style="color:#e2e8f0;font-family:'JetBrains Mono',monospace;font-size:1.1rem;">{intel['pulse_count']}</div></div>
                            <div><span style="color:#64748b;font-size:0.7rem;text-transform:uppercase;">Source</span><div style="color:#e2e8f0;font-size:0.9rem;">{intel['source']}</div></div>
                            <div><span style="color:#64748b;font-size:0.7rem;text-transform:uppercase;">Countries</span><div style="color:#e2e8f0;font-size:0.9rem;">{', '.join(intel['countries']) or 'N/A'}</div></div>
                        </div>
                        <div>{tags_html}</div>
                    </div>
                    """, unsafe_allow_html=True)
                else:
                    st.markdown("""
                    <div style="background:linear-gradient(145deg, #1a1f2e, #151a28);border:1px solid rgba(16,185,129,0.3);border-radius:12px;padding:20px;text-align:center;">
                        <div style="font-size:1.5rem;margin-bottom:8px;">&#9989;</div>
                        <div style="color:#6ee7b7;font-weight:600;">No Threat Intelligence Found</div>
                        <div style="color:#64748b;font-size:0.8rem;margin-top:4px;">This IP has no matches in threat feeds</div>
                    </div>
                    """, unsafe_allow_html=True)
        except Exception:
            st.info("Threat intel running in offline/demo mode - no OTX API key configured.")

    st.markdown("<div style='height:24px'></div>", unsafe_allow_html=True)

    # Known Threat IPs
    st.markdown("""
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:12px;">
        <div style="color:#e2e8f0;font-size:1.1rem;font-weight:600;">Known Threat Indicators</div>
        <div style="flex:1;height:1px;background:linear-gradient(90deg, #1e293b, transparent);"></div>
    </div>
    """, unsafe_allow_html=True)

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
                column_config={
                    "ip": st.column_config.TextColumn("IP Address", width="medium"),
                    "pulse_count": st.column_config.NumberColumn("Pulses", format="%d"),
                    "threat_score": st.column_config.ProgressColumn("Threat Score", min_value=0, max_value=100, format="%d"),
                    "tags": st.column_config.TextColumn("Tags", width="large"),
                    "countries": st.column_config.TextColumn("Country"),
                    "source": st.column_config.TextColumn("Source"),
                },
            )
    except Exception:
        st.info("No threat indicators available in demo mode. Connect an OTX API key for live threat data.")

    st.markdown("<div style='height:24px'></div>", unsafe_allow_html=True)

    # Attack source chart
    st.markdown("""
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:12px;">
        <div style="color:#e2e8f0;font-size:1.1rem;font-weight:600;">Attack Source Distribution</div>
        <div style="flex:1;height:1px;background:linear-gradient(90deg, #1e293b, transparent);"></div>
    </div>
    """, unsafe_allow_html=True)

    if "src_ip" in results.columns and "predicted_label" in results.columns:
        attacks = results[results["predicted_label"] != "Benign"]
        if not attacks.empty:
            ip_counts = attacks["src_ip"].value_counts().head(15).reset_index()
            ip_counts.columns = ["ip", "count"]
            fig = go.Figure(go.Bar(
                x=ip_counts["count"],
                y=ip_counts["ip"],
                orientation="h",
                marker=dict(
                    color=ip_counts["count"],
                    colorscale=[[0, "#1e3a5f"], [0.5, "#ef4444"], [1, "#fca5a5"]],
                ),
                text=ip_counts["count"],
                textposition="auto",
                textfont=dict(color="white", size=11),
            ))
            layout_opts = {**PLOTLY_TEMPLATE["layout"], "height": 450, "xaxis_title": "Attack Count"}
            layout_opts["yaxis"] = {**layout_opts.get("yaxis", {}), "autorange": "reversed"}
            fig.update_layout(**layout_opts)
            st.plotly_chart(fig, use_container_width=True, key="attack_sources")
