"""Tests for the detection engine."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from datetime import datetime
import pytest

from src.detection.alert_manager import AlertManager


class TestAlertManager:
    def test_create_alert(self):
        mgr = AlertManager()
        alert = mgr.create_alert(
            src_ip="1.2.3.4", dst_ip="5.6.7.8",
            severity="High", risk_score=75.0,
            attack_type="DDoS",
            description="Test alert",
        )
        assert alert is not None
        assert alert.severity == "High"
        assert alert.src_ip == "1.2.3.4"

    def test_dedup_within_window(self):
        mgr = AlertManager(dedup_window_minutes=5)
        ts = datetime(2024, 1, 1, 12, 0, 0)
        a1 = mgr.create_alert("1.2.3.4", "5.6.7.8", "High", 75, "DDoS", "first", timestamp=ts)
        a2 = mgr.create_alert("1.2.3.4", "5.6.7.8", "High", 75, "DDoS", "dupe", timestamp=ts)
        assert a1 is not None
        assert a2 is None  # Deduplicated

    def test_different_attacks_not_deduped(self):
        mgr = AlertManager()
        a1 = mgr.create_alert("1.2.3.4", "5.6.7.8", "High", 75, "DDoS", "first")
        a2 = mgr.create_alert("1.2.3.4", "5.6.7.8", "Medium", 60, "PortScan", "second")
        assert a1 is not None
        assert a2 is not None

    def test_get_alerts(self):
        mgr = AlertManager()
        mgr.create_alert("1.2.3.4", "5.6.7.8", "Critical", 90, "DDoS", "test1")
        mgr.create_alert("2.3.4.5", "5.6.7.8", "Low", 30, "PortScan", "test2")
        all_alerts = mgr.get_alerts()
        assert len(all_alerts) == 2
        critical = mgr.get_alerts(severity="Critical")
        assert len(critical) == 1

    def test_alert_summary(self):
        mgr = AlertManager()
        mgr.create_alert("1.2.3.4", "5.6.7.8", "Critical", 90, "DDoS", "test")
        mgr.create_alert("2.3.4.5", "5.6.7.8", "High", 75, "PortScan", "test")
        summary = mgr.get_alert_summary()
        assert summary["total"] == 2
        assert "Critical" in summary["by_severity"]
        assert "DDoS" in summary["by_attack_type"]

    def test_acknowledge(self):
        mgr = AlertManager()
        alert = mgr.create_alert("1.2.3.4", "5.6.7.8", "High", 75, "DDoS", "test")
        assert not alert.acknowledged
        mgr.acknowledge(alert.alert_id)
        assert alert.acknowledged
