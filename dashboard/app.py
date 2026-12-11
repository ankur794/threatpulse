"""ThreatPulse Dashboard — Streamlit entry point."""

import sys
from pathlib import Path

# Ensure project root is on path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st
import pandas as pd
from loguru import logger

from config.settings import settings
from dashboard.styles.theme import CUSTOM_CSS


def load_detection_results() -> pd.DataFrame:
    """Load detection results, running pipeline if needed."""
    results_path = settings.data.processed_dir / "detection_results.csv"

    if results_path.exists():
        df = pd.read_csv(results_path)
        df["timestamp"] = pd.to_datetime(df["timestamp"], format="mixed")
        return df

    # Try running detection on sample data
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

    # Fallback: load raw sample data
    if sample_path.exists():
        return pd.read_csv(sample_path)

    st.error("No data found. Run `python scripts/generate_sample_data.py` and `python scripts/train_models.py` first.")
    st.stop()


def main():
    st.set_page_config(
        page_title=settings.dashboard.page_title,
        page_icon=settings.dashboard.page_icon,
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

    # Sidebar branding
    st.sidebar.title("ThreatPulse")
    st.sidebar.caption("AI-Powered Network Threat Detection")
    st.sidebar.divider()

    # Load data once
    if "results" not in st.session_state:
        st.session_state["results"] = load_detection_results()

    # Navigation
    page = st.sidebar.radio(
        "Navigation",
        ["Overview", "Detections", "Threat Intel", "Analytics", "Reports"],
        index=0,
    )

    if page == "Overview":
        from dashboard.views.p01_overview import render
        render(st.session_state["results"])
    elif page == "Detections":
        from dashboard.views.p02_detections import render
        render(st.session_state["results"])
    elif page == "Threat Intel":
        from dashboard.views.p03_threat_intel import render
        render(st.session_state["results"])
    elif page == "Analytics":
        from dashboard.views.p04_analytics import render
        render(st.session_state["results"])
    elif page == "Reports":
        from dashboard.views.p05_reports import render
        render(st.session_state["results"])


if __name__ == "__main__":
    main()
