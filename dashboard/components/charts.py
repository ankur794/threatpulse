"""Chart components for the dashboard."""

import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
import numpy as np

from dashboard.styles.theme import SEVERITY_COLORS, ATTACK_COLORS, PLOTLY_TEMPLATE, COLORS


def severity_donut(results: pd.DataFrame) -> go.Figure:
    """Create severity distribution donut chart."""
    if "severity" not in results.columns:
        return go.Figure()
    counts = results["severity"].value_counts()
    fig = go.Figure(go.Pie(
        labels=counts.index,
        values=counts.values,
        hole=0.5,
        marker=dict(colors=[SEVERITY_COLORS.get(s, "#6b7280") for s in counts.index]),
        textinfo="label+percent",
        textfont=dict(color="white"),
    ))
    fig.update_layout(
        title="Severity Distribution",
        **PLOTLY_TEMPLATE["layout"],
        showlegend=True,
        legend=dict(font=dict(color=COLORS["text_secondary"])),
    )
    return fig


def attack_type_bar(results: pd.DataFrame) -> go.Figure:
    """Create attack type distribution bar chart."""
    if "predicted_label" not in results.columns:
        return go.Figure()
    counts = results["predicted_label"].value_counts()
    fig = go.Figure(go.Bar(
        x=counts.index,
        y=counts.values,
        marker_color=[ATTACK_COLORS.get(a, "#6b7280") for a in counts.index],
        text=counts.values,
        textposition="auto",
    ))
    fig.update_layout(
        title="Attack Type Distribution",
        xaxis_title="Attack Type",
        yaxis_title="Count",
        **PLOTLY_TEMPLATE["layout"],
    )
    return fig


def threat_timeline(results: pd.DataFrame) -> go.Figure:
    """Create threat timeline chart."""
    if "timestamp" not in results.columns:
        return go.Figure()
    df = results.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["hour"] = df["timestamp"].dt.floor("h")

    attacks = df[df["predicted_label"] != "Benign"] if "predicted_label" in df.columns else df
    timeline = attacks.groupby("hour").size().reset_index(name="count")

    fig = go.Figure(go.Scatter(
        x=timeline["hour"],
        y=timeline["count"],
        mode="lines+markers",
        line=dict(color=COLORS["accent_cyan"], width=2),
        marker=dict(size=6),
        fill="tozeroy",
        fillcolor="rgba(6, 182, 212, 0.1)",
    ))
    fig.update_layout(
        title="Threat Timeline",
        xaxis_title="Time",
        yaxis_title="Attack Count",
        **PLOTLY_TEMPLATE["layout"],
    )
    return fig


def risk_score_histogram(results: pd.DataFrame) -> go.Figure:
    """Create risk score distribution histogram."""
    if "risk_score" not in results.columns:
        return go.Figure()
    fig = go.Figure(go.Histogram(
        x=results["risk_score"],
        nbinsx=50,
        marker_color=COLORS["accent_blue"],
        opacity=0.8,
    ))
    # Add severity threshold lines
    for label, thresh in [("Critical", 85), ("High", 70), ("Medium", 50), ("Low", 25)]:
        fig.add_vline(x=thresh, line_dash="dash", line_color=SEVERITY_COLORS[label],
                      annotation_text=label, annotation_position="top")
    fig.update_layout(
        title="Risk Score Distribution",
        xaxis_title="Risk Score",
        yaxis_title="Count",
        **PLOTLY_TEMPLATE["layout"],
    )
    return fig


def top_ips_table(results: pd.DataFrame, n: int = 10) -> pd.DataFrame:
    """Return top N source IPs by attack count."""
    if "predicted_label" not in results.columns:
        return pd.DataFrame()
    attacks = results[results["predicted_label"] != "Benign"]
    top = attacks.groupby("src_ip").agg(
        attack_count=("predicted_label", "count"),
        avg_risk=("risk_score", "mean"),
        attack_types=("predicted_label", lambda x: ", ".join(x.unique())),
    ).sort_values("attack_count", ascending=False).head(n).reset_index()
    top["avg_risk"] = top["avg_risk"].round(1)
    return top


def confusion_matrix_heatmap(cm: np.ndarray, labels: list[str]) -> go.Figure:
    """Create confusion matrix heatmap."""
    fig = go.Figure(go.Heatmap(
        z=cm,
        x=labels,
        y=labels,
        colorscale="Blues",
        text=cm,
        texttemplate="%{text}",
        textfont={"size": 12},
    ))
    fig.update_layout(
        title="Confusion Matrix",
        xaxis_title="Predicted",
        yaxis_title="Actual",
        **PLOTLY_TEMPLATE["layout"],
    )
    return fig


def feature_importance_chart(importance_df: pd.DataFrame, top_n: int = 15) -> go.Figure:
    """Create horizontal bar chart of feature importance."""
    df = importance_df.head(top_n).sort_values("importance")
    fig = go.Figure(go.Bar(
        x=df["importance"],
        y=df["feature"],
        orientation="h",
        marker_color=COLORS["accent_cyan"],
    ))
    fig.update_layout(
        title=f"Top {top_n} Feature Importances",
        xaxis_title="Importance",
        **PLOTLY_TEMPLATE["layout"],
        height=400,
    )
    return fig


def roc_curve_chart(fpr_dict: dict, tpr_dict: dict, auc_dict: dict) -> go.Figure:
    """Create multi-class ROC curves."""
    fig = go.Figure()
    color_cycle = list(ATTACK_COLORS.values())
    for i, (cls_name, fpr) in enumerate(fpr_dict.items()):
        tpr = tpr_dict[cls_name]
        auc_val = auc_dict[cls_name]
        fig.add_trace(go.Scatter(
            x=fpr, y=tpr,
            name=f"{cls_name} (AUC={auc_val:.3f})",
            line=dict(color=color_cycle[i % len(color_cycle)]),
        ))
    fig.add_trace(go.Scatter(
        x=[0, 1], y=[0, 1],
        line=dict(color="gray", dash="dash"),
        showlegend=False,
    ))
    fig.update_layout(
        title="ROC Curves (One-vs-Rest)",
        xaxis_title="False Positive Rate",
        yaxis_title="True Positive Rate",
        **PLOTLY_TEMPLATE["layout"],
    )
    return fig
