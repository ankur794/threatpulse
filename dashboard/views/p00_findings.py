"""Key Findings landing page - shows headline results from all three experiments."""

import json
import streamlit as st
import plotly.graph_objects as go
from pathlib import Path

from dashboard.styles.theme import PLOTLY_TEMPLATE, COLORS

DOCS_DIR = Path(__file__).resolve().parent.parent.parent / "docs" / "results"


def _load_json(path: Path) -> dict | None:
    if path.exists():
        with open(path) as f:
            return json.load(f)
    return None


def _kpi_card(label: str, value: str, color: str = "#e2e8f0"):
    """Render a single KPI card with styled HTML."""
    return (
        f'<div style="background:rgba(30,41,59,0.5);border:1px solid rgba(51,65,85,0.5);'
        f'border-radius:10px;padding:16px 20px;text-align:center;">'
        f'<div style="color:#94a3b8;font-size:0.7rem;text-transform:uppercase;'
        f'letter-spacing:0.08em;margin-bottom:6px;">{label}</div>'
        f'<div style="color:{color};font-size:1.6rem;font-weight:700;'
        f'font-family:\'JetBrains Mono\',monospace;">{value}</div></div>'
    )


def _section_header(title: str, subtitle: str = ""):
    st.markdown(
        f'<h3 style="margin-top:28px;margin-bottom:4px;">{title}</h3>',
        unsafe_allow_html=True,
    )
    if subtitle:
        st.caption(subtitle)


def render(results):
    """Render the Key Findings page."""
    st.markdown(
        '<h1 style="margin-bottom:4px;">Key Findings</h1>',
        unsafe_allow_html=True,
    )
    st.caption(
        "Headline results from three experiments: UNSW-NB15 classification, "
        "cross-dataset generalisation, and ML vs Suricata rules."
    )

    # ----- UNSW-NB15 -----
    unsw = _load_json(DOCS_DIR / "metrics.json")
    if unsw:
        _section_header(
            "UNSW-NB15 Classification",
            f"XGBoost on {unsw.get('test_set_size', 0):,}-sample official test set",
        )
        cols = st.columns(4)
        cols[0].markdown(
            _kpi_card("Accuracy", f"{unsw['accuracy']:.1%}", "#3b82f6"),
            unsafe_allow_html=True,
        )
        cols[1].markdown(
            _kpi_card("Macro F1", f"{unsw['macro_f1']:.2f}", "#3b82f6"),
            unsafe_allow_html=True,
        )
        cols[2].markdown(
            _kpi_card("Weighted F1", f"{unsw['weighted_f1']:.2f}", "#3b82f6"),
            unsafe_allow_html=True,
        )
        cols[3].markdown(
            _kpi_card("Anomaly ROC-AUC", f"{unsw['anomaly_roc_auc']:.2f}", "#3b82f6"),
            unsafe_allow_html=True,
        )
        st.caption("See details on the **Analytics** page.")

    # ----- Cross-Dataset -----
    cross = _load_json(DOCS_DIR / "cross_dataset" / "metrics.json")
    if cross:
        _section_header(
            "Cross-Dataset Generalisation",
            "UNSW-NB15 vs CIC-IDS2017 using 11 shared features",
        )

        # Grouped bar chart of binary results
        experiments = [
            ("In-domain\nUNSW", cross["binary"]["in_domain_unsw"]),
            ("UNSW->CIC", cross["binary"]["cross_unsw_to_cic"]),
            ("CIC->UNSW", cross["binary"]["cross_cic_to_unsw"]),
            ("In-domain\nCIC", cross["binary"]["in_domain_cic"]),
        ]
        exp_names = [e[0] for e in experiments]
        acc_vals = [e[1]["accuracy"] for e in experiments]
        f1_vals = [e[1]["macro_f1"] for e in experiments]
        auc_vals = [e[1]["roc_auc"] for e in experiments]

        fig = go.Figure()
        fig.add_trace(go.Bar(
            name="Accuracy", x=exp_names, y=acc_vals,
            marker_color="#3b82f6",
            text=[f"{v:.1%}" for v in acc_vals], textposition="outside",
        ))
        fig.add_trace(go.Bar(
            name="Macro F1", x=exp_names, y=f1_vals,
            marker_color="#8b5cf6",
            text=[f"{v:.2f}" for v in f1_vals], textposition="outside",
        ))
        fig.add_trace(go.Bar(
            name="ROC-AUC", x=exp_names, y=auc_vals,
            marker_color="#10b981",
            text=[f"{v:.2f}" for v in auc_vals], textposition="outside",
        ))

        layout = dict(PLOTLY_TEMPLATE["layout"])
        layout.pop("title", None)
        fig.update_layout(**layout)
        fig.update_layout(
            barmode="group",
            yaxis=dict(range=[0, 1.18], tickformat=".0%"),
            legend=dict(orientation="h", yanchor="bottom", y=-0.18, xanchor="center", x=0.5),
            height=400,
            margin=dict(b=80),
            title=dict(text="Binary Classification (Normal vs Attack)", font=dict(size=14, color=COLORS["text_secondary"])),
        )
        st.plotly_chart(fig, use_container_width=True)
        st.caption("See details on the **Analytics** page.")

    # ----- ML vs Rules -----
    mlr = _load_json(DOCS_DIR / "ml_vs_rules" / "metrics.json")
    if mlr:
        _section_header(
            "ML vs Suricata Rules",
            "Binary XGBoost vs ET Open rules on CIC-IDS2017 Friday traffic",
        )

        overall = mlr.get("overall", {})
        ml = overall.get("ml", {})
        sur = overall.get("suricata", {})
        temporal = mlr.get("temporal_experiment", {}).get("metrics", {})

        cols = st.columns(3)
        cols[0].markdown(
            _kpi_card("ML Recall (random split)", f"{ml.get('attack_recall', 0):.1%}", "#3b82f6"),
            unsafe_allow_html=True,
        )
        cols[1].markdown(
            _kpi_card("Suricata Recall", f"{sur.get('attack_recall', 0):.1%}", "#ef4444"),
            unsafe_allow_html=True,
        )
        cols[2].markdown(
            _kpi_card("ML Recall (temporal split)", f"{temporal.get('attack_recall', 0):.1%}", "#f59e0b"),
            unsafe_allow_html=True,
        )
        st.caption("See details on the **ML vs Rules** page.")

    # ----- No data fallback -----
    if not unsw and not cross and not mlr:
        st.info(
            "No pre-computed results found in `docs/results/`. "
            "Run the experiments first (see README)."
        )
