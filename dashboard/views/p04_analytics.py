"""Analytics page — confusion matrix, feature importance, SHAP, ROC curves, real evaluation."""

import json
import streamlit as st
import pandas as pd
import numpy as np
import plotly.graph_objects as go
from pathlib import Path
from sklearn.metrics import roc_curve, auc
from sklearn.preprocessing import label_binarize

from dashboard.components.charts import confusion_matrix_heatmap, feature_importance_chart, roc_curve_chart
from dashboard.styles.theme import PLOTLY_TEMPLATE, COLORS

RESULTS_DIR = Path(__file__).resolve().parent.parent.parent / "docs" / "results"


def _render_real_evaluation():
    """Show saved UNSW-NB15 evaluation results (pre-computed metrics + images)."""
    metrics_path = RESULTS_DIR / "metrics.json"
    cm_path = RESULTS_DIR / "confusion_matrix.png"
    roc_path = RESULTS_DIR / "anomaly_roc.png"

    if not metrics_path.exists():
        st.info(
            "No UNSW-NB15 evaluation results found. "
            "To generate them, download the dataset and run:\n\n"
            "```bash\n"
            "python scripts/train_models.py --data unsw\n"
            "python scripts/evaluate_unsw.py\n"
            "```"
        )
        return

    with open(metrics_path) as f:
        metrics = json.load(f)

    st.markdown("---")
    st.markdown(
        '<div style="background:rgba(16,185,129,0.08);border:1px solid rgba(16,185,129,0.25);'
        'border-radius:8px;padding:8px 16px;margin-bottom:16px;font-size:0.8rem;color:#34d399;">'
        'Real data: <b>UNSW-NB15</b></div>',
        unsafe_allow_html=True,
    )
    st.subheader("Real Evaluation (UNSW-NB15 Test Set)")
    st.caption(
        "These metrics are from the official UNSW-NB15 test set (82,332 samples). "
        "The model was trained on the official training set with no data leakage. "
        "Class imbalance was handled with balanced sample weights."
    )

    # KPI row
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Accuracy", f"{metrics['accuracy']:.4f}")
    col2.metric("Macro F1", f"{metrics['macro_f1']:.4f}")
    col3.metric("Weighted F1", f"{metrics['weighted_f1']:.4f}")
    col4.metric("Anomaly ROC-AUC", f"{metrics['anomaly_roc_auc']:.4f}")

    # Per-class table
    per_class = metrics.get("per_class", {})
    if per_class:
        rows = []
        for cls, m in per_class.items():
            rows.append({
                "Class": cls,
                "Precision": f"{m['precision']:.4f}",
                "Recall": f"{m['recall']:.4f}",
                "F1-Score": f"{m['f1']:.4f}",
                "Support": f"{m['support']:,}",
            })
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    # Confusion matrix image
    if cm_path.exists():
        st.image(str(cm_path), caption="Confusion Matrix (UNSW-NB15 Test Set)")

    # Anomaly ROC image
    if roc_path.exists():
        st.image(str(roc_path), caption="Isolation Forest ROC: Normal vs Attack")


def _apply_theme(fig: go.Figure, title: str = "") -> go.Figure:
    layout = dict(PLOTLY_TEMPLATE["layout"])
    layout.pop("title", None)
    fig.update_layout(**layout)
    if title:
        fig.update_layout(title=dict(text=title, font=dict(size=14, color=COLORS["text_secondary"])))
    return fig


def _cross_dataset_plotly_charts(metrics: dict):
    """Render cross-dataset comparison as Plotly grouped bar charts."""
    exp_labels = {
        "in_domain_unsw": "UNSW->UNSW",
        "cross_unsw_to_cic": "UNSW->CIC",
        "cross_cic_to_unsw": "CIC->UNSW",
        "in_domain_cic": "CIC->CIC",
    }
    metric_names = ["accuracy", "macro_f1", "roc_auc"]
    metric_colors = ["#06b6d4", "#3b82f6", "#10b981"]

    for mode_key, mode_title in [("binary", "Binary"), ("multiclass", "Multi-class")]:
        mode_data = metrics.get(mode_key, {})
        if not mode_data:
            continue

        fig = go.Figure()
        exps = list(exp_labels.keys())
        x_labels = [exp_labels[e] for e in exps]

        for m_name, m_color in zip(metric_names, metric_colors):
            vals = [mode_data.get(e, {}).get(m_name, 0) for e in exps]
            fig.add_trace(go.Bar(
                name=m_name.replace("_", " ").title(),
                x=x_labels, y=vals,
                marker_color=m_color,
                text=[f"{v:.3f}" for v in vals],
                textposition="outside",
                textfont=dict(size=9),
            ))

        _apply_theme(fig, f"{mode_title} Classification Comparison")
        fig.update_layout(
            barmode="group",
            yaxis=dict(range=[0, 1.15]),
            legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="center", x=0.5),
            height=380,
        )
        st.plotly_chart(fig, use_container_width=True)


def _render_cross_dataset():
    """Show cross-dataset generalisation results (UNSW-NB15 vs CIC-IDS2017)."""
    cross_dir = RESULTS_DIR / "cross_dataset"
    metrics_path = cross_dir / "metrics.json"

    if not metrics_path.exists():
        st.info(
            "No cross-dataset results found. "
            "To generate them, download both datasets and run:\n\n"
            "```bash\n"
            "make crossdataset\n"
            "```"
        )
        return

    with open(metrics_path) as f:
        metrics = json.load(f)

    st.markdown("---")
    st.markdown(
        '<div style="background:rgba(16,185,129,0.08);border:1px solid rgba(16,185,129,0.25);'
        'border-radius:8px;padding:8px 16px;margin-bottom:16px;font-size:0.8rem;color:#34d399;">'
        'Real data: <b>UNSW-NB15 + CIC-IDS2017</b></div>',
        unsafe_allow_html=True,
    )
    st.subheader("Cross-Dataset Generalisation (UNSW-NB15 vs CIC-IDS2017)")
    st.caption(
        "Train on one dataset, test on another to measure how well the model generalises. "
        f"Only {metrics.get('n_shared_features', 11)} features shared between both datasets are used. "
        "Performance drops are expected and reveal distribution shift between capture environments."
    )

    # Summary table (binary mode)
    binary = metrics.get("binary", {})
    if binary:
        exp_labels = {
            "in_domain_unsw": ("UNSW", "UNSW"),
            "cross_unsw_to_cic": ("UNSW", "CIC"),
            "cross_cic_to_unsw": ("CIC", "UNSW"),
            "in_domain_cic": ("CIC", "CIC"),
        }
        rows = []
        for eid, (train_src, test_src) in exp_labels.items():
            r = binary.get(eid)
            if r:
                rows.append({
                    "Train": train_src,
                    "Test": test_src,
                    "Accuracy": f"{r['accuracy']:.4f}",
                    "Macro F1": f"{r['macro_f1']:.4f}",
                    "ROC-AUC": f"{r['roc_auc']:.4f}" if r.get("roc_auc") else "N/A",
                })
        if rows:
            st.markdown("**Binary Classification (Normal vs Attack)**")
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    # Plotly comparison charts (dark theme)
    _cross_dataset_plotly_charts(metrics)

    # Feature distribution shift (kept as PNG - requires raw data)
    dist_chart = cross_dir / "feature_distributions.png"
    if dist_chart.exists():
        st.image(str(dist_chart), caption="Feature Distribution Shift Between Datasets")

    st.info(
        "**Key takeaway:** Cross-dataset performance drops are expected and honest. "
        "UNSW-NB15 and CIC-IDS2017 were captured with different tools (Argus/Bro vs CICFlowMeter) "
        "in different network environments, creating distribution shift in the shared features. "
        "This demonstrates that intrusion detection models need retraining or domain adaptation "
        "when deployed in new environments."
    )


def render(results: pd.DataFrame):
    st.title("Model Analytics")

    data_source = st.session_state.get("data_source", "synthetic")

    try:
        from models.model_registry import ModelRegistry
        registry = ModelRegistry()

        metrics = registry.load("evaluation_metrics")
        label_encoder = registry.load("label_encoder")
        classifier = registry.load("threat_classifier")
        label_names = list(label_encoder.classes_)
    except Exception as e:
        st.warning(f"Could not load model artifacts: {e}. Train models first.")
        # Still try to show real evaluation results
        _render_real_evaluation()
        return

    if data_source == "synthetic":
        st.warning(
            "Models are trained on **synthetic demo data**. "
            "These metrics reflect demo accuracy, NOT real-world performance. "
            "For honest evaluation, see the UNSW-NB15 results below."
        )

    # Show real UNSW evaluation first (most important for recruiters)
    _render_real_evaluation()

    # Cross-dataset generalisation
    _render_cross_dataset()

    # Tabs for different analytics views
    tab1, tab2, tab3 = st.tabs(["Classification Metrics", "Feature Importance", "ROC Curves"])

    with tab1:
        source_label = "Demo (Synthetic)" if data_source == "synthetic" else "UNSW-NB15"
        st.subheader(f"Classification Report - {source_label}")
        report = metrics.get("report", {})
        if report:
            report_rows = []
            for cls in label_names:
                if cls in report:
                    r = report[cls]
                    report_rows.append({
                        "Class": cls,
                        "Precision": f"{r['precision']:.3f}",
                        "Recall": f"{r['recall']:.3f}",
                        "F1-Score": f"{r['f1-score']:.3f}",
                        "Support": int(r["support"]),
                    })
            st.dataframe(pd.DataFrame(report_rows), use_container_width=True, hide_index=True)

        accuracy = metrics.get("accuracy", 0)
        st.metric("Overall Accuracy", f"{accuracy:.4f}")

        # Confusion matrix
        cm = metrics.get("confusion_matrix")
        if cm is not None:
            st.plotly_chart(
                confusion_matrix_heatmap(cm, label_names),
                use_container_width=True,
            )

    with tab2:
        st.subheader("Feature Importance (XGBoost)")
        importance_df = classifier.get_feature_importance()
        st.plotly_chart(
            feature_importance_chart(importance_df),
            use_container_width=True,
        )

        # SHAP analysis
        st.subheader("SHAP Feature Impact")
        if st.button("Compute SHAP Values", help="This may take a moment"):
            with st.spinner("Computing SHAP values..."):
                try:
                    from config.settings import settings
                    from src.data_pipeline.ingestion import load_csv
                    from src.data_pipeline.preprocessing import preprocess
                    from src.data_pipeline.feature_engineering import prepare_features, get_feature_columns

                    sample_path = settings.data.sample_dir / "sample_flows.csv"
                    df = load_csv(sample_path)
                    df = preprocess(df)
                    df = prepare_features(df)
                    feature_cols = get_feature_columns()
                    scaler = registry.load("scaler")
                    X = scaler.transform(df[feature_cols].values[:500])

                    shap_data = classifier.compute_shap_values(X, max_samples=200)

                    import shap
                    import matplotlib.pyplot as plt
                    fig, ax = plt.subplots(figsize=(10, 6))
                    shap_vals = shap_data["shap_values"]
                    if isinstance(shap_vals, list):
                        mean_shap = np.abs(np.array(shap_vals)).mean(axis=0)
                    else:
                        mean_shap = np.abs(shap_vals)
                    shap.summary_plot(
                        mean_shap, shap_data["X_sample"],
                        feature_names=feature_cols,
                        plot_type="bar", show=False,
                    )
                    st.pyplot(fig)
                except Exception as e:
                    st.error(f"SHAP computation failed: {e}")

    with tab3:
        st.subheader("ROC Curves (One-vs-Rest)")
        try:
            from config.settings import settings
            from src.data_pipeline.ingestion import load_csv
            from src.data_pipeline.preprocessing import preprocess
            from src.data_pipeline.feature_engineering import prepare_features, get_feature_columns, encode_labels

            sample_path = settings.data.sample_dir / "sample_flows.csv"
            df = load_csv(sample_path)
            df = preprocess(df)
            df = prepare_features(df)
            feature_cols = get_feature_columns()
            scaler = registry.load("scaler")
            X = scaler.transform(df[feature_cols].values)
            y_encoded, _ = encode_labels(df["label"])
            y_bin = label_binarize(y_encoded, classes=range(len(label_names)))
            y_proba = classifier.predict_proba(X)

            fpr_dict, tpr_dict, auc_dict = {}, {}, {}
            for i, cls in enumerate(label_names):
                fpr_dict[cls], tpr_dict[cls], _ = roc_curve(y_bin[:, i], y_proba[:, i])
                auc_dict[cls] = auc(fpr_dict[cls], tpr_dict[cls])

            st.plotly_chart(
                roc_curve_chart(fpr_dict, tpr_dict, auc_dict),
                use_container_width=True,
            )
        except Exception as e:
            st.warning(f"Could not generate ROC curves: {e}")

