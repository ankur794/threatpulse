"""AlienVault OTX API wrapper with graceful degradation."""

from loguru import logger

from config.settings import settings
from src.threat_intel.intel_cache import IntelCache


class OTXClient:
    """Wrapper around AlienVault OTX API.

    Gracefully degrades to demo mode if no API key is configured.
    """

    def __init__(self):
        self.api_key = settings.threat_intel.otx_api_key
        self.cache = IntelCache()
        self.otx = None

        if self.api_key:
            try:
                from OTXv2 import OTXv2
                self.otx = OTXv2(self.api_key)
                logger.info("OTX client initialized with API key")
            except Exception as e:
                logger.warning(f"Failed to initialize OTX client: {e}")
        else:
            logger.info("No OTX API key — running in demo mode")

    @property
    def is_live(self) -> bool:
        return self.otx is not None

    def lookup_ip(self, ip: str) -> dict:
        """Look up threat intel for an IP address.

        Returns cached data if available, queries OTX if live, or returns
        empty result for demo mode.
        """
        # Check cache first
        cached = self.cache.get(ip)
        if cached is not None:
            return cached

        if self.otx is None:
            return self._empty_result(ip)

        try:
            general = self.otx.get_indicator_details_by_section("IPv4", ip, "general")
            pulses = general.get("pulse_info", {})
            pulse_list = pulses.get("pulses", [])

            result = {
                "ip": ip,
                "pulse_count": len(pulse_list),
                "pulse_names": [p.get("name", "") for p in pulse_list[:10]],
                "tags": list({tag for p in pulse_list for tag in p.get("tags", [])}),
                "countries": list({
                    p.get("targeted_countries", ["Unknown"])[0]
                    for p in pulse_list if p.get("targeted_countries")
                }),
                "threat_score": min(100, len(pulse_list) * 8),
                "source": "OTX-Live",
            }
            self.cache.set(ip, result)
            return result

        except Exception as e:
            logger.warning(f"OTX lookup failed for {ip}: {e}")
            return self._empty_result(ip)

    def _empty_result(self, ip: str) -> dict:
        return {
            "ip": ip,
            "pulse_count": 0,
            "pulse_names": [],
            "tags": [],
            "countries": [],
            "threat_score": 0,
            "source": "none",
        }

    def get_pulse_feed(self, limit: int = 20) -> list[dict]:
        """Get recent pulses from OTX subscriptions."""
        if self.otx is None:
            return []
        try:
            pulses = self.otx.getall(limit=limit)
            return [
                {
                    "id": p.get("id", ""),
                    "name": p.get("name", ""),
                    "description": p.get("description", "")[:200],
                    "tags": p.get("tags", []),
                    "created": p.get("created", ""),
                    "indicators_count": len(p.get("indicators", [])),
                }
                for p in pulses
            ]
        except Exception as e:
            logger.warning(f"Failed to fetch pulse feed: {e}")
            return []
