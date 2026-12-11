"""Analytics page — confusion matrix, feature importance, SHAP, ROC curves."""

import streamlit as st
import pandas as pd
import numpy as np
from sklearn.metrics import roc_curve, auc
from sklearn.preprocessing import label_binarize

from dashboard.components.charts import confusion_matrix_heatmap, feature_importance_chart, roc_curve_chart
from dashboard.styles.theme import PLOTLY_TEMPLATE


def render(results: pd.DataFrame):
    st.title("Model Analytics")

    try:
        from models.model_registry import ModelRegistry
        registry = ModelRegistry()

        metrics = registry.load("evaluation_metrics")
        label_encoder = registry.load("label_encoder")
        classifier = registry.load("threat_classifier")
        label_names = list(label_encoder.classes_)
    except Exception as e:
        st.warning(f"Could not load model artifacts: {e}. Train models first.")
        return

    # Tabs for different analytics views
    tab1, tab2, tab3 = st.tabs(["Classification Metrics", "Feature Importance", "ROC Curves"])

    with tab1:
        st.subheader("Classification Report")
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
                    # For multi-class, use mean absolute SHAP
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
