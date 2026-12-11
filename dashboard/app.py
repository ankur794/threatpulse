"""ThreatPulse Dashboard - Streamlit entry point."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st
import pandas as pd
from loguru import logger
from datetime import datetime

from config.settings import settings
from dashboard.styles.theme import CUSTOM_CSS


def load_detection_results() -> pd.DataFrame:
    """Load detection results, running pipeline if needed."""
    results_path = settings.data.processed_dir / "detection_results.csv"

    if results_path.exists():
        df = pd.read_csv(results_path)
        df["timestamp"] = pd.to_datetime(df["timestamp"], format="mixed")
        return df

    sample_path = settings.data.sample_dir / "sample_flows.csv"
    if sample_path.exists():
        try:
            from src.detection.detector import ThreatDetector
            detector = ThreatDetector()
            df = detector.detect_file(str(sample_path))
            df.to_csv(results_path, index=False)
            st.session_state["detector"] = detector
            return df
        except Exception as e:
            logger.warning(f"Detection pipeline failed: {e}")

    if sample_path.exists():
        return pd.read_csv(sample_path)

    st.error("No data found. Run `make generate train detect` first.")
    st.stop()


def _detect_data_source() -> str:
    """Detect whether the loaded models were trained on synthetic or UNSW data."""
    try:
        from models.model_registry import ModelRegistry
        registry = ModelRegistry()
        # Check if label_encoder has UNSW classes
        le = registry.load("label_encoder")
        if "Normal" in le.classes_ and "Generic" in le.classes_:
            return "unsw"
    except Exception:
        pass
    return "synthetic"


SIDEBAR_HEADER = """
<div style="text-align:center;padding:16px 0 8px 0;">
    <div style="font-size:2rem;margin-bottom:4px;">&#128737;</div>
    <div style="font-size:1.4rem;font-weight:700;color:#e2e8f0;letter-spacing:-0.02em;">ThreatPulse</div>
    <div style="font-size:0.7rem;color:#64748b;text-transform:uppercase;letter-spacing:0.15em;margin-top:4px;">
        Threat Detection Platform
    </div>
    <div style="margin-top:12px;padding:6px 12px;background:rgba(16,185,129,0.1);border:1px solid rgba(16,185,129,0.2);border-radius:6px;display:inline-block;">
        <span style="display:inline-block;width:6px;height:6px;background:#10b981;border-radius:50%;margin-right:6px;box-shadow:0 0 8px #10b981;"></span>
        <span style="color:#10b981;font-size:0.7rem;font-weight:600;letter-spacing:0.05em;">SYSTEM ACTIVE</span>
    </div>
</div>
"""

NAV_ICONS = {
    "Overview": "&#9632;",
    "Detections": "&#9888;",
    "Threat Intel": "&#127760;",
    "Analytics": "&#128202;",
    "Reports": "&#128196;",
}


def main():
    st.set_page_config(
        page_title="ThreatPulse | Threat Detection",
        page_icon="shield",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

    # Sidebar
    st.sidebar.markdown(SIDEBAR_HEADER, unsafe_allow_html=True)
    st.sidebar.markdown("---")

    # Load data once
    if "results" not in st.session_state:
        with st.spinner("Loading detection data..."):
            st.session_state["results"] = load_detection_results()
            st.session_state["data_source"] = _detect_data_source()

    # Data source badge
    data_source = st.session_state.get("data_source", "synthetic")
    if data_source == "synthetic":
        badge_color = "#f59e0b"
        badge_text = "DEMO DATA (SYNTHETIC)"
    else:
        badge_color = "#10b981"
        badge_text = "UNSW-NB15"
    st.sidebar.markdown(f"""
    <div style="text-align:center;margin-bottom:8px;">
        <span style="padding:4px 10px;background:rgba({badge_color[1:3]},{badge_color[3:5]},{badge_color[5:7]},0.15);
               border:1px solid {badge_color};border-radius:4px;color:{badge_color};
               font-size:0.6rem;font-weight:700;letter-spacing:0.08em;">{badge_text}</span>
    </div>
    """, unsafe_allow_html=True)

    # Navigation
    page = st.sidebar.radio(
        "NAVIGATION",
        list(NAV_ICONS.keys()),
        index=0,
    )

    # Sidebar footer stats
    results = st.session_state["results"]
    st.sidebar.markdown("---")
    total_attacks = (results["predicted_label"] != "Benign").sum() if "predicted_label" in results.columns else 0
    critical_count = (results["severity"] == "Critical").sum() if "severity" in results.columns else 0
    st.sidebar.markdown(f"""
    <div style="padding:12px;background:rgba(26,31,46,0.6);border-radius:8px;border:1px solid rgba(30,41,59,0.5);">
        <div style="color:#64748b;font-size:0.65rem;text-transform:uppercase;letter-spacing:0.1em;font-weight:600;">Quick Stats</div>
        <div style="display:flex;justify-content:space-between;margin-top:8px;">
            <div style="text-align:center;">
                <div style="color:#f1f5f9;font-family:'JetBrains Mono',monospace;font-size:1.1rem;font-weight:700;">{len(results):,}</div>
                <div style="color:#64748b;font-size:0.6rem;text-transform:uppercase;">Flows</div>
            </div>
            <div style="text-align:center;">
                <div style="color:#f97316;font-family:'JetBrains Mono',monospace;font-size:1.1rem;font-weight:700;">{total_attacks:,}</div>
                <div style="color:#64748b;font-size:0.6rem;text-transform:uppercase;">Threats</div>
            </div>
            <div style="text-align:center;">
                <div style="color:#ef4444;font-family:'JetBrains Mono',monospace;font-size:1.1rem;font-weight:700;">{critical_count}</div>
                <div style="color:#64748b;font-size:0.6rem;text-transform:uppercase;">Critical</div>
            </div>
        </div>
    </div>
    """, unsafe_allow_html=True)

    st.sidebar.markdown(f"""
    <div style="margin-top:16px;text-align:center;color:#475569;font-size:0.6rem;">
        v1.0.0 | Last scan: {datetime.now().strftime('%H:%M:%S')}
    </div>
    """, unsafe_allow_html=True)

    # Page routing
    if page == "Overview":
        from dashboard.views.p01_overview import render
        render(results)
    elif page == "Detections":
        from dashboard.views.p02_detections import render
        render(results)
    elif page == "Threat Intel":
        from dashboard.views.p03_threat_intel import render
        render(results)
    elif page == "Analytics":
        from dashboard.views.p04_analytics import render
        render(results)
    elif page == "Reports":
        from dashboard.views.p05_reports import render
        render(results)


if __name__ == "__main__":
    main()
