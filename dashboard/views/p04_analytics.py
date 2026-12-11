"""Analytics page — confusion matrix, feature importance, SHAP, ROC curves, real evaluation."""

import json
import streamlit as st
import pandas as pd
import numpy as np
from pathlib import Path
from sklearn.metrics import roc_curve, auc
from sklearn.preprocessing import label_binarize

from dashboard.components.charts import confusion_matrix_heatmap, feature_importance_chart, roc_curve_chart
from dashboard.styles.theme import PLOTLY_TEMPLATE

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

