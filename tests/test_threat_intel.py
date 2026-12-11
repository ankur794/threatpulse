"""Tests for threat intelligence modules."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import time
import pytest

from src.threat_intel.intel_cache import IntelCache


class TestIntelCache:
    def test_set_get(self, tmp_path):
        cache = IntelCache(db_path=tmp_path / "test.db", ttl=3600)
        cache.set("1.2.3.4", {"pulse_count": 5, "score": 80})
        result = cache.get("1.2.3.4")
        assert result is not None
        assert result["pulse_count"] == 5

    def test_missing_key(self, tmp_path):
        cache = IntelCache(db_path=tmp_path / "test.db")
        assert cache.get("9.9.9.9") is None

    def test_ttl_expiration(self, tmp_path):
        cache = IntelCache(db_path=tmp_path / "test.db", ttl=1)
        cache.set("1.2.3.4", {"data": True})
        time.sleep(1.1)
        assert cache.get("1.2.3.4") is None

    def test_delete(self, tmp_path):
        cache = IntelCache(db_path=tmp_path / "test.db")
        cache.set("1.2.3.4", {"data": True})
        cache.delete("1.2.3.4")
        assert cache.get("1.2.3.4") is None

    def test_size(self, tmp_path):
        cache = IntelCache(db_path=tmp_path / "test.db")
        assert cache.size() == 0
        cache.set("1.1.1.1", {"a": 1})
        cache.set("2.2.2.2", {"b": 2})
        assert cache.size() == 2

    def test_get_all(self, tmp_path):
        cache = IntelCache(db_path=tmp_path / "test.db", ttl=3600)
        cache.set("1.1.1.1", {"a": 1})
        cache.set("2.2.2.2", {"b": 2})
        all_data = cache.get_all()
        assert len(all_data) == 2
