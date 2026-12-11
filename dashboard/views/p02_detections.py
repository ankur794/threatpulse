"""Detections page - sortable table + detail drilldown."""

import streamlit as st
import pandas as pd

from dashboard.components.tables import detection_table
from dashboard.components.charts import risk_score_histogram
from dashboard.components.filters import apply_all_filters
from dashboard.styles.theme import SEVERITY_COLORS, severity_badge_html


def render(results: pd.DataFrame):
    st.markdown("""
    <div style="margin-bottom:8px;">
        <h1 style="margin:0;font-size:1.8rem;">Detection Results</h1>
        <p style="color:#64748b;font-size:0.85rem;margin:4px 0 0 0;">
            Detailed view of all analyzed network flows with risk scoring breakdown
        </p>
    </div>
    """, unsafe_allow_html=True)

    filtered = apply_all_filters(results)

    # Risk score distribution
    st.plotly_chart(risk_score_histogram(filtered), use_container_width=True, key="risk_hist")

    st.markdown("<div style='height:16px'></div>", unsafe_allow_html=True)

    # Detection table
    st.markdown(f"""
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:12px;">
        <div style="color:#e2e8f0;font-size:1.1rem;font-weight:600;">Detection Log</div>
        <div style="background:rgba(6,182,212,0.1);border:1px solid rgba(6,182,212,0.2);border-radius:6px;padding:2px 10px;">
            <span style="color:#06b6d4;font-size:0.75rem;font-weight:600;font-family:'JetBrains Mono',monospace;">{len(filtered):,} flows</span>
        </div>
        <div style="flex:1;height:1px;background:linear-gradient(90deg, #1e293b, transparent);"></div>
    </div>
    """, unsafe_allow_html=True)
    detection_table(filtered, page_size=50)

    # Detail drilldown
    st.markdown("<div style='height:24px'></div>", unsafe_allow_html=True)
    st.markdown("""
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:12px;">
        <div style="color:#e2e8f0;font-size:1.1rem;font-weight:600;">Flow Inspector</div>
        <div style="flex:1;height:1px;background:linear-gradient(90deg, #1e293b, transparent);"></div>
    </div>
    """, unsafe_allow_html=True)

    if "flow_id" in filtered.columns and len(filtered) > 0:
        flow_ids = filtered.sort_values("risk_score", ascending=False)["flow_id"].head(50).tolist()
        selected_id = st.selectbox("Select Flow ID", flow_ids, label_visibility="collapsed")

        if selected_id:
            row = filtered[filtered["flow_id"] == selected_id].iloc[0]
            severity = row.get("severity", "Info")
            sev_color = SEVERITY_COLORS.get(severity, "#6b7280")

            # Detail card
            st.markdown(f"""
            <div style="background:linear-gradient(145deg, #1a1f2e 0%, #151a28 100%);border:1px solid rgba(30,41,59,0.8);border-top:3px solid {sev_color};border-radius:12px;padding:24px;margin-top:12px;">
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;">
                    <div style="color:#94a3b8;font-family:'JetBrains Mono',monospace;font-size:0.85rem;">Flow ID: {row.get('flow_id', 'N/A')}</div>
                    {severity_badge_html(severity)}
                </div>
                <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(220px, 1fr));gap:24px;">
                    <div>
                        <div style="color:#64748b;font-size:0.65rem;text-transform:uppercase;letter-spacing:0.1em;font-weight:600;margin-bottom:12px;">Connection Info</div>
                        <div style="color:#94a3b8;font-size:0.8rem;margin-bottom:6px;">Source</div>
                        <div style="color:#e2e8f0;font-family:'JetBrains Mono',monospace;font-size:0.9rem;margin-bottom:12px;">{row.get('src_ip', 'N/A')}:{row.get('src_port', 'N/A')}</div>
                        <div style="color:#94a3b8;font-size:0.8rem;margin-bottom:6px;">Destination</div>
                        <div style="color:#e2e8f0;font-family:'JetBrains Mono',monospace;font-size:0.9rem;margin-bottom:12px;">{row.get('dst_ip', 'N/A')}:{row.get('dst_port', 'N/A')}</div>
                        <div style="color:#94a3b8;font-size:0.8rem;margin-bottom:6px;">Protocol / Duration</div>
                        <div style="color:#e2e8f0;font-family:'JetBrains Mono',monospace;font-size:0.9rem;">Proto {row.get('protocol', 'N/A')} | {row.get('duration', 0):.4f}s</div>
                    </div>
                    <div>
                        <div style="color:#64748b;font-size:0.65rem;text-transform:uppercase;letter-spacing:0.1em;font-weight:600;margin-bottom:12px;">Risk Signals</div>
                        <div style="display:flex;justify-content:space-between;margin-bottom:8px;"><span style="color:#94a3b8;font-size:0.8rem;">Risk Score</span><span style="color:{sev_color};font-family:'JetBrains Mono',monospace;font-weight:700;font-size:1rem;">{row.get('risk_score', 0):.1f}</span></div>
                        <div style="display:flex;justify-content:space-between;margin-bottom:8px;"><span style="color:#94a3b8;font-size:0.8rem;">Anomaly Score</span><span style="color:#06b6d4;font-family:'JetBrains Mono',monospace;">{row.get('anomaly_score', 0):.3f}</span></div>
                        <div style="display:flex;justify-content:space-between;margin-bottom:8px;"><span style="color:#94a3b8;font-size:0.8rem;">Classification</span><span style="color:#3b82f6;font-family:'JetBrains Mono',monospace;">{row.get('classification_confidence', 0):.3f}</span></div>
                        <div style="display:flex;justify-content:space-between;margin-bottom:8px;"><span style="color:#94a3b8;font-size:0.8rem;">Intel Score</span><span style="color:#f59e0b;font-family:'JetBrains Mono',monospace;">{row.get('intel_score', 0):.3f}</span></div>
                    </div>
                    <div>
                        <div style="color:#64748b;font-size:0.65rem;text-transform:uppercase;letter-spacing:0.1em;font-weight:600;margin-bottom:12px;">Classification</div>
                        <div style="color:#94a3b8;font-size:0.8rem;margin-bottom:6px;">Predicted Label</div>
                        <div style="color:#e2e8f0;font-weight:600;font-size:1rem;margin-bottom:12px;">{row.get('predicted_label', 'N/A')}</div>
                        <div style="color:#94a3b8;font-size:0.8rem;margin-bottom:6px;">True Label</div>
                        <div style="color:#e2e8f0;font-family:'JetBrains Mono',monospace;font-size:0.9rem;margin-bottom:12px;">{row.get('label', 'N/A')}</div>
                        <div style="color:#94a3b8;font-size:0.8rem;margin-bottom:6px;">Traffic Volume</div>
                        <div style="color:#e2e8f0;font-family:'JetBrains Mono',monospace;font-size:0.9rem;">{row.get('total_fwd_packets', 0)} fwd / {row.get('total_bwd_packets', 0)} bwd pkts</div>
                    </div>
                </div>
            </div>
            """, unsafe_allow_html=True)
    else:
        st.info("No detection results available.")
