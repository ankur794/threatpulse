"""Alert creation, deduplication, and storage."""

import uuid
from datetime import datetime, timedelta
from loguru import logger

from src.data_pipeline.schemas import Alert


class AlertManager:
    """Manage alerts with deduplication within time windows."""

    def __init__(self, dedup_window_minutes: int = 5):
        self.dedup_window = timedelta(minutes=dedup_window_minutes)
        self.alerts: list[Alert] = []
        self._recent: dict[str, datetime] = {}  # key -> last alert time

    def _dedup_key(self, src_ip: str, dst_ip: str, attack_type: str) -> str:
        return f"{src_ip}|{dst_ip}|{attack_type}"

    def create_alert(
        self,
        src_ip: str,
        dst_ip: str,
        severity: str,
        risk_score: float,
        attack_type: str,
        description: str,
        detection_ids: list[str] | None = None,
        intel_matches: list[dict] | None = None,
        timestamp: datetime | None = None,
    ) -> Alert | None:
        """Create an alert if not deduplicated within the time window."""
        ts = timestamp or datetime.now()
        key = self._dedup_key(src_ip, dst_ip, attack_type)

        if key in self._recent:
            if ts - self._recent[key] < self.dedup_window:
                return None

        self._recent[key] = ts

        alert = Alert(
            alert_id=str(uuid.uuid4())[:12],
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            severity=severity,
            risk_score=risk_score,
            attack_type=attack_type,
            description=description,
            detection_ids=detection_ids or [],
            intel_matches=intel_matches or [],
        )
        self.alerts.append(alert)
        return alert

    def get_alerts(self, severity: str | None = None, limit: int = 100) -> list[Alert]:
        """Get alerts, optionally filtered by severity."""
        alerts = self.alerts
        if severity:
            alerts = [a for a in alerts if a.severity == severity]
        return sorted(alerts, key=lambda a: a.timestamp, reverse=True)[:limit]

    def get_alert_summary(self) -> dict:
        """Return summary statistics of alerts."""
        from collections import Counter
        severities = Counter(a.severity for a in self.alerts)
        attack_types = Counter(a.attack_type for a in self.alerts)
        return {
            "total": len(self.alerts),
            "by_severity": dict(severities),
            "by_attack_type": dict(attack_types),
        }

    def acknowledge(self, alert_id: str) -> bool:
        for alert in self.alerts:
            if alert.alert_id == alert_id:
                alert.acknowledged = True
                return True
        return False
