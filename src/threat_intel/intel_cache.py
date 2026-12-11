"""SQLite-based threat intelligence cache with TTL."""

import json
import sqlite3
import time
from pathlib import Path
from loguru import logger

from config.settings import settings


class IntelCache:
    """SQLite cache for threat intelligence lookups with TTL expiration."""

    def __init__(self, db_path: Path | None = None, ttl: int | None = None):
        self.db_path = db_path or (settings.data.cache_dir / "intel_cache.db")
        self.ttl = ttl or settings.threat_intel.intel_cache_ttl
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS intel_cache (
                    ip TEXT PRIMARY KEY,
                    data TEXT NOT NULL,
                    timestamp REAL NOT NULL
                )
            """)
            conn.commit()

    def get(self, ip: str) -> dict | None:
        """Get cached intel for an IP. Returns None if expired or missing."""
        with sqlite3.connect(str(self.db_path)) as conn:
            row = conn.execute(
                "SELECT data, timestamp FROM intel_cache WHERE ip = ?", (ip,)
            ).fetchone()

        if row is None:
            return None

        data, ts = row
        if time.time() - ts > self.ttl:
            self.delete(ip)
            return None

        return json.loads(data)

    def set(self, ip: str, data: dict) -> None:
        """Cache intel data for an IP."""
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO intel_cache (ip, data, timestamp) VALUES (?, ?, ?)",
                (ip, json.dumps(data), time.time()),
            )
            conn.commit()

    def delete(self, ip: str) -> None:
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute("DELETE FROM intel_cache WHERE ip = ?", (ip,))
            conn.commit()

    def clear_expired(self) -> int:
        """Remove all expired entries. Returns count removed."""
        cutoff = time.time() - self.ttl
        with sqlite3.connect(str(self.db_path)) as conn:
            cursor = conn.execute("DELETE FROM intel_cache WHERE timestamp < ?", (cutoff,))
            conn.commit()
            return cursor.rowcount

    def size(self) -> int:
        with sqlite3.connect(str(self.db_path)) as conn:
            row = conn.execute("SELECT COUNT(*) FROM intel_cache").fetchone()
            return row[0]

    def get_all(self) -> dict[str, dict]:
        """Return all non-expired cached entries."""
        cutoff = time.time() - self.ttl
        with sqlite3.connect(str(self.db_path)) as conn:
            rows = conn.execute(
                "SELECT ip, data FROM intel_cache WHERE timestamp >= ?", (cutoff,)
            ).fetchall()
        return {ip: json.loads(data) for ip, data in rows}
