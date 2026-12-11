"""Filter components for the dashboard sidebar."""

import streamlit as st
import pandas as pd


def severity_filter(results: pd.DataFrame) -> pd.DataFrame:
    """Add severity filter to sidebar."""
    if "severity" not in results.columns:
        return results
    severities = results["severity"].unique().tolist()
    selected = st.sidebar.multiselect("Severity", severities, default=severities)
    return results[results["severity"].isin(selected)]


def attack_type_filter(results: pd.DataFrame) -> pd.DataFrame:
    """Add attack type filter to sidebar."""
    if "predicted_label" not in results.columns:
        return results
    types = results["predicted_label"].unique().tolist()
    selected = st.sidebar.multiselect("Attack Type", types, default=types)
    return results[results["predicted_label"].isin(selected)]


def risk_score_filter(results: pd.DataFrame) -> pd.DataFrame:
    """Add risk score range filter to sidebar."""
    if "risk_score" not in results.columns:
        return results
    min_score, max_score = st.sidebar.slider(
        "Risk Score Range", 0.0, 100.0, (0.0, 100.0), step=1.0,
    )
    return results[(results["risk_score"] >= min_score) & (results["risk_score"] <= max_score)]


def apply_all_filters(results: pd.DataFrame) -> pd.DataFrame:
    """Apply all sidebar filters."""
    st.sidebar.header("Filters")
    results = severity_filter(results)
    results = attack_type_filter(results)
    results = risk_score_filter(results)
    return results
