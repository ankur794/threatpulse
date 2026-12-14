"""Stream-parse Suricata eve.json and extract alert events as a DataFrame.

Memory-safe: reads line by line, never loads the full file into memory.
"""

import json
from pathlib import Path

import pandas as pd
from loguru import logger


ALERT_FIELDS = [
    "timestamp", "src_ip", "dest_ip", "src_port", "dest_port", "proto",
    "signature", "signature_id", "category", "severity",
]


def parse_eve_alerts(eve_path: str | Path) -> pd.DataFrame:
    """Parse eve.json and return a DataFrame of alert events.

    Args:
        eve_path: Path to Suricata eve.json file.

    Returns:
        DataFrame with columns: timestamp, src_ip, dest_ip, src_port,
        dest_port, proto, signature, signature_id, category, severity.
    """
    eve_path = Path(eve_path)
    if not eve_path.exists():
        raise FileNotFoundError(f"eve.json not found at {eve_path}")

    alerts = []
    total_events = 0
    parse_errors = 0

    with open(eve_path, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            total_events += 1
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                parse_errors += 1
                continue

            if event.get("event_type") != "alert":
                continue

            alert_info = event.get("alert", {})
            row = {
                "timestamp": event.get("timestamp"),
                "src_ip": event.get("src_ip"),
                "dest_ip": event.get("dest_ip"),
                "src_port": event.get("src_port"),
                "dest_port": event.get("dest_port"),
                "proto": event.get("proto"),
                "signature": alert_info.get("signature"),
                "signature_id": alert_info.get("signature_id"),
                "category": alert_info.get("category"),
                "severity": alert_info.get("severity"),
            }
            alerts.append(row)

    if parse_errors > 0:
        logger.warning(f"Skipped {parse_errors}/{total_events} lines with JSON parse errors")

    df = pd.DataFrame(alerts, columns=ALERT_FIELDS)

    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], format="mixed", utc=True)

    logger.info(
        f"Parsed eve.json: {total_events} total events, {len(df)} alerts, "
        f"{df['signature_id'].nunique() if not df.empty else 0} unique signatures"
    )
    return df
