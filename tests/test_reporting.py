"""Tests for PDF report generation."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
import pandas as pd

from src.reporting.pdf_generator import ReportGenerator


@pytest.fixture
def sample_results():
    """Minimal DataFrame with the columns required by ReportGenerator."""
    return pd.DataFrame({
        "predicted_label": ["DDoS", "Benign", "Reconnaissance", "DDoS"],
        "severity": ["Critical", "Info", "High", "Medium"],
        "risk_score": [92.0, 5.0, 78.0, 55.0],
        "src_ip": ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.1"],
        "dst_ip": ["192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4"],
        "dst_port": [80, 443, 22, 8080],
        "timestamp": pd.to_datetime([
            "2024-01-01 12:00:00",
            "2024-01-01 12:01:00",
            "2024-01-01 12:02:00",
            "2024-01-01 12:03:00",
        ]),
    })


class TestReportGenerator:
    def test_executive_summary_returns_pdf_bytes(self, sample_results):
        gen = ReportGenerator()
        result = gen.executive_summary(sample_results)
        assert isinstance(result, bytes)
        assert result.startswith(b"%PDF")

    def test_full_incident_report_returns_pdf_bytes(self, sample_results):
        gen = ReportGenerator()
        result = gen.full_incident_report(sample_results)
        assert isinstance(result, bytes)
        assert result.startswith(b"%PDF")

    def test_top_threats_report_returns_pdf_bytes(self, sample_results):
        gen = ReportGenerator()
        result = gen.top_threats_report(sample_results)
        assert isinstance(result, bytes)
        assert result.startswith(b"%PDF")
