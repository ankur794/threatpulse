"""Correlate IPs with threat intelligence data."""

import pandas as pd
from pathlib import Path
from loguru import logger

from config.settings import settings
from src.threat_intel.otx_client import OTXClient
from src.threat_intel.intel_cache import IntelCache


class ThreatCorrelator:
    """Correlate detection IPs with threat intelligence sources."""

    def __init__(self):
        self.otx = OTXClient()
        self.cache = IntelCache()
        self._demo_threats: dict[str, dict] = {}
        self._load_demo_threats()

    def _load_demo_threats(self):
        """Load pre-populated threat data for demo mode."""
        path = settings.data.sample_dir / "sample_threats.csv"
        if path.exists():
            df = pd.read_csv(path)
            for _, row in df.iterrows():
                self._demo_threats[row["ip"]] = {
                    "ip": row["ip"],
                    "pulse_count": int(row["pulse_count"]),
                    "threat_score": float(row["threat_score"]),
                    "tags": str(row["tags"]).split(","),
                    "countries": [str(row["country"])],
                    "pulse_names": [f"Pulse-{row['ip'][:8]}"],
                    "source": row.get("source", "Demo"),
                }
            logger.info(f"Loaded {len(self._demo_threats)} demo threat records")

    def lookup(self, ip: str) -> dict:
        """Look up threat intel for an IP — tries OTX, then demo data."""
        if self.otx.is_live:
            result = self.otx.lookup_ip(ip)
            if result["pulse_count"] > 0:
                return result

        if ip in self._demo_threats:
            return self._demo_threats[ip]

        return {
            "ip": ip, "pulse_count": 0, "threat_score": 0,
            "tags": [], "countries": [], "pulse_names": [], "source": "none",
        }

    def compute_intel_score(self, ip: str) -> float:
        """Compute normalized intel score [0, 1] for an IP."""
        intel = self.lookup(ip)
        return min(1.0, intel["threat_score"] / 100.0)

    def correlate_batch(self, ips: list[str]) -> dict[str, dict]:
        """Look up threat intel for a batch of IPs."""
        results = {}
        unique_ips = set(ips)
        for ip in unique_ips:
            results[ip] = self.lookup(ip)

        matched = sum(1 for r in results.values() if r["pulse_count"] > 0)
        logger.info(f"Correlated {len(unique_ips)} unique IPs — {matched} with threat intel matches")
        return results

    def get_all_threats(self) -> list[dict]:
        """Return all known threats (from cache + demo data)."""
        threats = dict(self._demo_threats)
        cached = self.cache.get_all()
        for ip, data in cached.items():
            if data.get("pulse_count", 0) > 0:
                threats[ip] = data
        return list(threats.values())
