"""Chart components for the dashboard."""

import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
import numpy as np

from dashboard.styles.theme import SEVERITY_COLORS, ATTACK_COLORS, PLOTLY_TEMPLATE, COLORS


def _apply_theme(fig: go.Figure, title: str = "") -> go.Figure:
    """Apply the standard theme to a figure."""
    layout = dict(PLOTLY_TEMPLATE["layout"])
    layout.pop("title", None)  # Remove title template to avoid conflicts
    fig.update_layout(**layout)
    if title:
        fig.update_layout(title=dict(text=title, font=dict(size=14, color=COLORS["text_secondary"])))
    return fig


def severity_donut(results: pd.DataFrame) -> go.Figure:
    if "severity" not in results.columns:
        return go.Figure()
    counts = results["severity"].value_counts()
    order = ["Critical", "High", "Medium", "Low", "Info"]
    counts = counts.reindex([s for s in order if s in counts.index])
    fig = go.Figure(go.Pie(
        labels=counts.index,
        values=counts.values,
        hole=0.6,
        marker=dict(
            colors=[SEVERITY_COLORS.get(s, "#6b7280") for s in counts.index],
            line=dict(color="#0a0e17", width=2),
        ),
        textinfo="label+percent",
        textfont=dict(color="white", size=11),
        hovertemplate="<b>%{label}</b><br>Count: %{value:,}<br>Percentage: %{percent}<extra></extra>",
    ))
    _apply_theme(fig, "Severity Distribution")
    fig.update_layout(
        showlegend=True,
        legend=dict(font=dict(color=COLORS["text_secondary"], size=11), orientation="v", x=1.02),
        annotations=[dict(
            text=f"<b>{len(results):,}</b><br><span style='font-size:10px'>flows</span>",
            showarrow=False, font=dict(size=16, color=COLORS["text_primary"]),
        )],
    )
    return fig


def attack_type_bar(results: pd.DataFrame) -> go.Figure:
    if "predicted_label" not in results.columns:
        return go.Figure()
    counts = results["predicted_label"].value_counts()
    fig = go.Figure(go.Bar(
        x=counts.index,
        y=counts.values,
        marker=dict(
            color=[ATTACK_COLORS.get(a, "#6b7280") for a in counts.index],
            line=dict(color="rgba(255,255,255,0.1)", width=1),
        ),
        text=counts.values,
        textposition="outside",
        textfont=dict(color=COLORS["text_secondary"], size=11),
        hovertemplate="<b>%{x}</b><br>Count: %{y:,}<extra></extra>",
    ))
    _apply_theme(fig, "Attack Type Distribution")
    fig.update_layout(
        yaxis=dict(showgrid=True),
        bargap=0.3,
    )
    return fig


def threat_timeline(results: pd.DataFrame) -> go.Figure:
    if "timestamp" not in results.columns:
        return go.Figure()
    df = results.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["hour"] = df["timestamp"].dt.floor("h")

    attacks = df[df["predicted_label"] != "Benign"] if "predicted_label" in df.columns else df
    timeline = attacks.groupby("hour").size().reset_index(name="count")

    fig = go.Figure()
    fig.add_trace(go.Scatter(
        x=timeline["hour"], y=timeline["count"],
        mode="lines",
        line=dict(color=COLORS["accent_cyan"], width=2.5, shape="spline"),
        fill="tozeroy",
        fillcolor="rgba(6, 182, 212, 0.08)",
        hovertemplate="<b>%{x|%H:%M}</b><br>Attacks: %{y}<extra></extra>",
        name="Attacks",
    ))
    fig.add_trace(go.Scatter(
        x=timeline["hour"], y=timeline["count"],
        mode="markers",
        marker=dict(size=5, color=COLORS["accent_cyan"],
                    line=dict(width=1, color="rgba(6,182,212,0.5)")),
        hoverinfo="skip",
        showlegend=False,
    ))
    _apply_theme(fig, "Threat Activity Timeline")
    fig.update_layout(height=320, showlegend=False)
    return fig


def risk_score_histogram(results: pd.DataFrame) -> go.Figure:
    if "risk_score" not in results.columns:
        return go.Figure()

    fig = go.Figure(go.Histogram(
        x=results["risk_score"],
        nbinsx=50,
        marker=dict(
            color=results["risk_score"],
            colorscale=[[0, "#1e3a5f"], [0.3, "#3b82f6"], [0.6, "#f59e0b"], [0.8, "#f97316"], [1, "#ef4444"]],
            line=dict(color="rgba(255,255,255,0.05)", width=0.5),
        ),
        hovertemplate="Risk: %{x:.0f}<br>Count: %{y}<extra></extra>",
    ))
    for label, thresh in [("Critical", 85), ("High", 70), ("Medium", 50), ("Low", 25)]:
        fig.add_vline(x=thresh, line_dash="dot", line_color=SEVERITY_COLORS[label], line_width=1.5,
                      annotation_text=label, annotation_position="top",
                      annotation_font=dict(size=10, color=SEVERITY_COLORS[label]))
    _apply_theme(fig, "Risk Score Distribution")
    fig.update_layout(height=300)
    return fig


def top_ips_table(results: pd.DataFrame, n: int = 10) -> pd.DataFrame:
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
    fig = go.Figure(go.Heatmap(
        z=cm, x=labels, y=labels,
        colorscale=[[0, "#0a1628"], [0.5, "#1e40af"], [1, "#60a5fa"]],
        text=cm, texttemplate="%{text}",
        textfont={"size": 13, "color": "white"},
        hovertemplate="Actual: %{y}<br>Predicted: %{x}<br>Count: %{z}<extra></extra>",
    ))
    _apply_theme(fig, "Confusion Matrix")
    fig.update_layout(xaxis_title="Predicted", yaxis_title="Actual")
    return fig


def feature_importance_chart(importance_df: pd.DataFrame, top_n: int = 15) -> go.Figure:
    df = importance_df.head(top_n).sort_values("importance")
    fig = go.Figure(go.Bar(
        x=df["importance"], y=df["feature"],
        orientation="h",
        marker=dict(
            color=df["importance"],
            colorscale=[[0, "#164e63"], [1, "#06b6d4"]],
            line=dict(color="rgba(255,255,255,0.1)", width=0.5),
        ),
        text=df["importance"].apply(lambda x: f"{x:.3f}"),
        textposition="outside",
        textfont=dict(size=10, color=COLORS["text_secondary"]),
    ))
    _apply_theme(fig, f"Top {top_n} Feature Importances")
    fig.update_layout(height=450)
    return fig


def roc_curve_chart(fpr_dict: dict, tpr_dict: dict, auc_dict: dict) -> go.Figure:
    fig = go.Figure()
    color_cycle = list(ATTACK_COLORS.values())
    for i, (cls_name, fpr) in enumerate(fpr_dict.items()):
        tpr = tpr_dict[cls_name]
        auc_val = auc_dict[cls_name]
        fig.add_trace(go.Scatter(
            x=fpr, y=tpr,
            name=f"{cls_name} (AUC={auc_val:.3f})",
            line=dict(color=color_cycle[i % len(color_cycle)], width=2),
        ))
    fig.add_trace(go.Scatter(
        x=[0, 1], y=[0, 1],
        line=dict(color="rgba(100,116,139,0.4)", dash="dash", width=1),
        showlegend=False,
    ))
    _apply_theme(fig, "ROC Curves (One-vs-Rest)")
    fig.update_layout(
        legend=dict(font=dict(size=11)),
        xaxis_title="False Positive Rate",
        yaxis_title="True Positive Rate",
    )
    return fig
