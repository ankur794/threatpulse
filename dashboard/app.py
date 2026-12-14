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


@st.cache_resource(show_spinner="Training models on demo data (first run only)...")
def _auto_train_synthetic():
    """Auto-train on synthetic data if no models exist (e.g. Streamlit Cloud)."""
    from sklearn.model_selection import train_test_split
    from src.data_pipeline.ingestion import load_csv
    from src.data_pipeline.preprocessing import preprocess
    from src.data_pipeline.feature_engineering import (
        prepare_features, get_feature_columns, encode_labels, scale_features,
        compute_balanced_weights,
    )
    from models.anomaly_detector import AnomalyDetector
    from models.threat_classifier import ThreatClassifier
    from models.model_registry import ModelRegistry

    sample_path = settings.data.sample_dir / "sample_flows.csv"
    df = load_csv(sample_path)
    df = preprocess(df)
    df = prepare_features(df)

    feature_cols = get_feature_columns()
    X = df[feature_cols].values
    y_encoded, label_encoder = encode_labels(df["label"])

    X_train, X_test, y_train, y_test = train_test_split(
        X, y_encoded, test_size=0.2, random_state=42, stratify=y_encoded,
    )
    X_train_scaled, X_test_scaled, scaler = scale_features(X_train, X_test)

    detector = AnomalyDetector()
    detector.fit(X_train_scaled)

    n_classes = len(label_encoder.classes_)
    classifier = ThreatClassifier(n_classes=n_classes)
    weights = compute_balanced_weights(y_train)
    classifier.fit(X_train_scaled, y_train, feature_names=feature_cols, sample_weight=weights)
    metrics = classifier.evaluate(X_test_scaled, y_test, label_names=list(label_encoder.classes_))

    registry = ModelRegistry()
    registry.save(detector, "anomaly_detector")
    registry.save(classifier, "threat_classifier", metadata={"data_source": "synthetic"})
    registry.save(scaler, "scaler")
    registry.save(label_encoder, "label_encoder")
    registry.save(metrics, "evaluation_metrics", metadata={"data_source": "synthetic"})

    # Save benign medians for SHAP explanations (use raw X_train, not scaled)
    import numpy as np
    benign_idx = label_encoder.transform(["Benign"])[0]
    benign_mask = y_train == benign_idx
    if benign_mask.sum() > 0:
        benign_medians = dict(zip(feature_cols, np.median(X_train[benign_mask], axis=0)))
        registry.save(benign_medians, "benign_medians")

    logger.info("Auto-trained models on synthetic demo data")
    return True


def _ensure_models_exist():
    """Check if models exist; auto-train if missing (Streamlit Cloud)."""
    from models.model_registry import ModelRegistry
    registry = ModelRegistry()
    if not registry.exists("threat_classifier"):
        sample_path = settings.data.sample_dir / "sample_flows.csv"
        if sample_path.exists():
            _auto_train_synthetic()
        else:
            return False
    return True


def load_detection_results() -> pd.DataFrame:
    """Load detection results, running pipeline if needed."""
    results_path = settings.data.processed_dir / "detection_results.csv"

    if results_path.exists():
        df = pd.read_csv(results_path)
        df["timestamp"] = pd.to_datetime(df["timestamp"], format="mixed")
        # Re-run detection if frequency_score column is missing (added in v1.1)
        if "frequency_score" not in df.columns:
            results_path.unlink()
            logger.info("Re-running detection to add frequency_score column")
        else:
            return df

    sample_path = settings.data.sample_dir / "sample_flows.csv"
    if sample_path.exists():
        _ensure_models_exist()
        try:
            from src.detection.detector import ThreatDetector
            detector = ThreatDetector()
            df = detector.detect_file(str(sample_path))
            results_path.parent.mkdir(parents=True, exist_ok=True)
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
    <div style="margin-top:12px;padding:6px 12px;background:rgba(100,116,139,0.1);border:1px solid rgba(100,116,139,0.2);border-radius:6px;display:inline-block;">
        <span style="display:inline-block;width:6px;height:6px;background:#64748b;border-radius:50%;margin-right:6px;"></span>
        <span style="color:#64748b;font-size:0.7rem;font-weight:600;letter-spacing:0.05em;">PORTFOLIO DEMO</span>
    </div>
</div>
"""

NAV_ICONS = {
    "Findings": "&#128269;",
    "Overview": "&#9632;",
    "Detections": "&#9888;",
    "Threat Intel": "&#127760;",
    "Analytics": "&#128202;",
    "Reports": "&#128196;",
    "ML vs Rules": "&#9878;",
}


def _demo_banner():
    """Show a subtle amber banner when running on synthetic demo data."""
    if st.session_state.get("data_source") == "synthetic":
        st.markdown(
            '<div style="background:rgba(245,158,11,0.08);border:1px solid rgba(245,158,11,0.2);'
            'border-radius:8px;padding:8px 16px;margin-bottom:16px;font-size:0.8rem;color:#fbbf24;">'
            'Demo data (synthetic). For real model performance, see '
            '<b>Analytics &rarr; Real Evaluation (UNSW-NB15)</b>.</div>',
            unsafe_allow_html=True,
        )


def _real_data_badge(dataset: str = "CIC-IDS2017"):
    """Show a green badge for pages using real (non-synthetic) data."""
    st.markdown(
        f'<div style="background:rgba(16,185,129,0.08);border:1px solid rgba(16,185,129,0.25);'
        f'border-radius:8px;padding:8px 16px;margin-bottom:16px;font-size:0.8rem;color:#34d399;">'
        f'Real data: <b>{dataset}</b></div>',
        unsafe_allow_html=True,
    )


def main():
    st.set_page_config(
        page_title="ThreatPulse | Network Threat Detection",
        page_icon="\U0001f6e1\ufe0f",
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

    # Navigation (before badge so we know what page we're on)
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

    # About section
    st.sidebar.markdown("""
    <div style="padding:12px;background:rgba(26,31,46,0.6);border-radius:8px;border:1px solid rgba(30,41,59,0.5);margin-top:12px;">
        <div style="color:#64748b;font-size:0.65rem;text-transform:uppercase;letter-spacing:0.1em;font-weight:600;margin-bottom:6px;">About ThreatPulse</div>
        <div style="color:#94a3b8;font-size:0.72rem;line-height:1.5;">
            AI-powered network threat detection prototype using two-stage ML
            (Isolation Forest + XGBoost). This dashboard runs on synthetic demo data.
            Real model results trained on UNSW-NB15 are on the Analytics page.
        </div>
    </div>
    """, unsafe_allow_html=True)

    # Footer with links
    st.sidebar.markdown("""
    <div style="margin-top:16px;text-align:center;">
        <div style="color:#94a3b8;font-size:0.7rem;font-weight:600;margin-bottom:6px;">Built by Ankur Bajaj</div>
        <div style="display:flex;justify-content:center;gap:12px;margin-bottom:8px;">
            <a href="https://github.com/ankur794/threatpulse" target="_blank" style="color:#64748b;font-size:0.7rem;text-decoration:none;">GitHub</a>
            <a href="https://linkedin.com/in/ankurbajaj794" target="_blank" style="color:#64748b;font-size:0.7rem;text-decoration:none;">LinkedIn</a>
        </div>
        <div style="color:#475569;font-size:0.55rem;">v1.0.0</div>
    </div>
    """, unsafe_allow_html=True)

    # Pages that use synthetic demo data
    SYNTHETIC_PAGES = {"Overview", "Detections", "Threat Intel", "Reports"}

    # Page routing with per-page data banners
    if page in SYNTHETIC_PAGES:
        _demo_banner()

    if page == "Findings":
        _real_data_badge("UNSW-NB15 + CIC-IDS2017")
        from dashboard.views.p00_findings import render
        render(results)
    elif page == "Overview":
        from dashboard.views.p01_overview import render
        render(results)
    elif page == "Detections":
        from dashboard.views.p02_detections import render
        render(results)
    elif page == "Threat Intel":
        from dashboard.views.p03_threat_intel import render
        render(results)
    elif page == "Analytics":
        # Analytics mixes synthetic model artifacts with real evaluation results;
        # the page itself labels each section appropriately.
        from dashboard.views.p04_analytics import render
        render(results)
    elif page == "Reports":
        from dashboard.views.p05_reports import render
        render(results)
    elif page == "ML vs Rules":
        _real_data_badge("CIC-IDS2017")
        from dashboard.views.p06_ml_vs_rules import render
        render(results)


if __name__ == "__main__":
    main()
