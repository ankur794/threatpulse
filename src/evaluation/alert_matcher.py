"""Match Suricata alerts to CIC-IDS2017 labelled flows by 5-tuple + timestamp.

Matching algorithm:
  1. Build a lookup index on (frozenset(ips), frozenset(ports)) for O(1) candidate lookup.
  2. For each Suricata alert, find candidate flows whose IPs and ports match
     (checking both directions since alert src/dst may be swapped vs flow).
  3. Verify the alert timestamp falls within [flow_start - tolerance, flow_end + tolerance].
  4. If multiple flows match, pick the one with the closest start time.

Timezone note:
  CIC-IDS2017 timestamps are in ADT (UTC-3, New Brunswick, July 2017).
  Suricata eve.json timestamps are UTC. The offset is verified empirically
  and documented in the output.
"""

import pandas as pd
import numpy as np
from loguru import logger


def _build_flow_index(
    flows: pd.DataFrame,
) -> dict[tuple[frozenset, frozenset, str], list[int]]:
    """Build a lookup index for fast candidate matching.

    Key: (frozenset({ip1, ip2}), frozenset({port1, port2}), protocol)
    Value: list of row indices in flows DataFrame.
    """
    index: dict[tuple[frozenset, frozenset, str], list[int]] = {}

    for idx, row in flows.iterrows():
        ip_key = frozenset({row["Src IP"], row["Dst IP"]})
        port_key = frozenset({int(row["Src Port"]), int(row["Dst Port"])})
        proto = str(row["Protocol"]).upper()
        key = (ip_key, port_key, proto)

        if key not in index:
            index[key] = []
        index[key].append(idx)

    return index


def _detect_timezone_offset(
    alerts: pd.DataFrame, flows: pd.DataFrame,
) -> pd.Timedelta:
    """Empirically detect the timezone offset between alerts (UTC) and flows.

    Compares the first few alert timestamps against their matched flows
    to find the most likely offset. Expected: 3 hours (ADT = UTC-3).

    Returns:
        pd.Timedelta to ADD to flow timestamps to convert them to UTC.
    """
    # CIC-IDS2017 was collected in New Brunswick, Canada (ADT = UTC-3)
    # So flow_time_utc = flow_time_local + 3 hours
    expected_offset = pd.Timedelta(hours=3)

    # Try to verify empirically with a small sample
    if alerts.empty or flows.empty:
        logger.info(f"Using expected ADT offset: +{expected_offset}")
        return expected_offset

    # Take first 100 alerts and check if +3h offset produces reasonable matches
    sample_alerts = alerts.head(100)
    offsets_to_try = [
        pd.Timedelta(hours=3),   # ADT (expected)
        pd.Timedelta(hours=4),   # AST
        pd.Timedelta(hours=0),   # Already UTC
    ]

    best_offset = expected_offset
    best_matches = 0

    for offset in offsets_to_try:
        matches = 0
        for _, alert in sample_alerts.iterrows():
            alert_ts = alert["timestamp"]
            # Find any flow within 60s of alert time (generous window for verification)
            flow_times = flows["Timestamp"] + offset
            close = (flow_times - alert_ts).abs() < pd.Timedelta(seconds=60)
            if close.any():
                matches += 1
        if matches > best_matches:
            best_matches = matches
            best_offset = offset

    logger.info(
        f"Timezone detection: best offset = +{best_offset} "
        f"({best_matches}/{len(sample_alerts)} sample alerts matched within 60s)"
    )
    return best_offset


def match_alerts_to_flows(
    alerts: pd.DataFrame,
    flows: pd.DataFrame,
    tolerance_seconds: float = 1.0,
    tz_offset: pd.Timedelta | None = None,
) -> pd.DataFrame:
    """Match Suricata alerts to CIC labelled flows.

    Args:
        alerts: DataFrame from eve_parser.parse_eve_alerts().
        flows: DataFrame from cic_labelled_loader.load_labelled_flows().
        tolerance_seconds: Timestamp matching tolerance in seconds.
        tz_offset: Timedelta to add to flow timestamps to convert to UTC.
            If None, auto-detected from the data.

    Returns:
        flows DataFrame with added columns:
        - suricata_detected: bool, True if any Suricata alert matched this flow.
        - suricata_signatures: list of matching signature strings.
        - suricata_signature_ids: list of matching signature IDs.
        - suricata_alert_count: number of matching alerts.

        Also logs match statistics and raises a warning if match rate is too low.
    """
    flows = flows.copy()

    # Initialize output columns
    flows["suricata_detected"] = False
    flows["suricata_signatures"] = [[] for _ in range(len(flows))]
    flows["suricata_signature_ids"] = [[] for _ in range(len(flows))]
    flows["suricata_alert_count"] = 0

    if alerts.empty:
        logger.warning("No alerts to match (empty alerts DataFrame)")
        empty_stats = {
            "total_alerts": 0, "matched_alerts": 0, "unmatched_alerts": 0,
            "match_rate": 0.0, "flows_with_alerts": 0,
            "total_flows": len(flows), "tz_offset_hours": 0,
            "tolerance_seconds": tolerance_seconds,
        }
        return flows, empty_stats

    # Detect or use provided timezone offset
    if tz_offset is None:
        tz_offset = _detect_timezone_offset(alerts, flows)

    # Convert flow timestamps to UTC
    flow_start_utc = flows["Timestamp"] + tz_offset
    flow_end_utc = flows["flow_end"] + tz_offset

    # Ensure alert timestamps are UTC (they should be from eve_parser)
    alert_ts = alerts["timestamp"]
    if alert_ts.dt.tz is not None:
        alert_ts = alert_ts.dt.tz_localize(None)

    tolerance = pd.Timedelta(seconds=tolerance_seconds)

    # Build flow lookup index
    logger.info("Building flow lookup index...")
    flow_index = _build_flow_index(flows)
    logger.info(f"Index has {len(flow_index)} unique 5-tuple keys for {len(flows)} flows")

    # Match each alert
    matched_alerts = 0
    unmatched_alerts = 0
    multi_match_alerts = 0

    for alert_idx, alert in alerts.iterrows():
        a_ip_key = frozenset({alert["src_ip"], alert["dest_ip"]})
        a_port_key = frozenset({int(alert["src_port"]), int(alert["dest_port"])})
        a_proto = str(alert["proto"]).upper()
        key = (a_ip_key, a_port_key, a_proto)

        candidates = flow_index.get(key, [])
        if not candidates:
            unmatched_alerts += 1
            continue

        # Check timestamp for each candidate
        a_ts = alert_ts.iloc[alert_idx] if isinstance(alert_ts, pd.Series) else alert["timestamp"]
        if hasattr(a_ts, "tz") and a_ts.tz is not None:
            a_ts = a_ts.tz_localize(None)

        best_flow_idx = None
        best_time_diff = pd.Timedelta.max

        for flow_idx in candidates:
            f_start = flow_start_utc.iloc[flow_idx]
            f_end = flow_end_utc.iloc[flow_idx]

            # Alert should fall within [flow_start - tolerance, flow_end + tolerance]
            if (f_start - tolerance) <= a_ts <= (f_end + tolerance):
                time_diff = abs(a_ts - f_start)
                if time_diff < best_time_diff:
                    best_time_diff = time_diff
                    best_flow_idx = flow_idx

        if best_flow_idx is not None:
            matched_alerts += 1
            flows.at[best_flow_idx, "suricata_detected"] = True
            flows.at[best_flow_idx, "suricata_signatures"].append(alert["signature"])
            flows.at[best_flow_idx, "suricata_signature_ids"].append(alert["signature_id"])
            flows.at[best_flow_idx, "suricata_alert_count"] += 1
        else:
            unmatched_alerts += 1

    total_alerts = len(alerts)
    match_rate = matched_alerts / total_alerts if total_alerts > 0 else 0.0

    logger.info(
        f"Alert matching complete: "
        f"{matched_alerts}/{total_alerts} matched ({match_rate:.1%}), "
        f"{unmatched_alerts} unmatched"
    )
    logger.info(
        f"Flows with Suricata alerts: "
        f"{flows['suricata_detected'].sum()}/{len(flows)}"
    )

    match_stats = {
        "total_alerts": total_alerts,
        "matched_alerts": matched_alerts,
        "unmatched_alerts": unmatched_alerts,
        "match_rate": round(match_rate, 4),
        "flows_with_alerts": int(flows["suricata_detected"].sum()),
        "total_flows": len(flows),
        "tz_offset_hours": tz_offset.total_seconds() / 3600,
        "tolerance_seconds": tolerance_seconds,
    }

    if match_rate < 0.5:
        logger.error(
            f"ALERT: Match rate is {match_rate:.1%} (< 50%). "
            f"This suggests a problem with 5-tuple or timestamp matching. "
            f"Check timezone offset and column mapping."
        )

    return flows, match_stats
