"""Match Suricata alerts to CIC-IDS2017 labelled flows by 5-tuple + timestamp.

Matching algorithm (vectorized):
  1. Create direction-invariant join keys on both alerts and flows.
  2. Merge on join key to get all candidate (alert, flow) pairs.
  3. Filter by timestamp: alert time within [floor(flow_start, minute) - tol,
     flow_end + tol]. CIC timestamps have only minute precision, so the start
     is rounded down before applying tolerance.
  4. Aggregate matched signatures per flow.

Timezone note:
  CIC-IDS2017 timestamps are in ADT (UTC-3, New Brunswick, July 2017).
  Suricata eve.json timestamps may carry a local-timezone offset; pandas
  stores them internally as UTC. The flow->UTC offset is verified empirically
  and documented in the output.
"""

import pandas as pd
import numpy as np
from loguru import logger


def classify_alert(signature: str) -> str:
    """Classify a Suricata alert as 'security' or 'protocol_anomaly'.

    Security alerts come from rulesets (ET Open, etc.) and indicate potential
    threats. Protocol anomaly alerts are Suricata's built-in decoder/stream
    events (invalid checksums, stream reassembly issues) which are noise in
    this context.
    """
    if signature.startswith("SURICATA "):
        return "protocol_anomaly"
    return "security"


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


def _make_join_key(ip1, ip2, port1, port2, proto):
    """Create a direction-invariant join key string."""
    ips = tuple(sorted([str(ip1), str(ip2)]))
    ports = tuple(sorted([int(port1), int(port2)]))
    return f"{ips[0]}|{ips[1]}|{ports[0]}|{ports[1]}|{str(proto).upper()}"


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

    if alerts.empty or flows.empty:
        logger.info(f"Using expected ADT offset: +{expected_offset}")
        return expected_offset

    # Vectorized verification: compare first 100 alerts against flow time range
    sample_alerts = alerts.head(100).copy()
    alert_ts = sample_alerts["timestamp"]
    if alert_ts.dt.tz is not None:
        alert_ts = alert_ts.dt.tz_localize(None)

    flow_min = flows["Timestamp"].min()
    flow_max = flows["Timestamp"].max()

    offsets_to_try = [
        pd.Timedelta(hours=3),   # ADT (expected)
        pd.Timedelta(hours=4),   # AST
        pd.Timedelta(hours=0),   # Already UTC
    ]

    best_offset = expected_offset
    best_in_range = 0

    for offset in offsets_to_try:
        # Check how many alerts fall within the flow time range after offset
        adjusted_min = flow_min + offset
        adjusted_max = flow_max + offset
        in_range = ((alert_ts >= adjusted_min) & (alert_ts <= adjusted_max)).sum()
        if in_range > best_in_range:
            best_in_range = in_range
            best_offset = offset

    logger.info(
        f"Timezone detection: best offset = +{best_offset} "
        f"({best_in_range}/{len(sample_alerts)} sample alerts within flow time range)"
    )
    return best_offset


def match_alerts_to_flows(
    alerts: pd.DataFrame,
    flows: pd.DataFrame,
    tolerance_seconds: float = 60.0,
    tz_offset: pd.Timedelta | None = None,
) -> tuple[pd.DataFrame, dict]:
    """Match Suricata alerts to CIC labelled flows (vectorized).

    Args:
        alerts: DataFrame from eve_parser.parse_eve_alerts().
        flows: DataFrame from cic_labelled_loader.load_labelled_flows().
        tolerance_seconds: Timestamp matching tolerance in seconds. Default 60
            because CIC timestamps have only minute precision.
        tz_offset: Timedelta to add to flow timestamps to convert to UTC.
            If None, auto-detected from the data.

    Returns:
        Tuple of (flows_df, match_stats_dict).
        flows_df has added columns:
        - suricata_detected: bool
        - suricata_signatures: list of matching signature strings
        - suricata_signature_ids: list of matching signature IDs
        - suricata_alert_count: number of matching alerts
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

    tolerance = pd.Timedelta(seconds=tolerance_seconds)

    # --- Prepare flow timestamps (convert to UTC, make tz-naive) ---
    flow_start_utc = flows["Timestamp"] + tz_offset
    flow_end_utc = flows["flow_end"] + tz_offset
    if flow_start_utc.dt.tz is not None:
        flow_start_utc = flow_start_utc.dt.tz_localize(None)
        flow_end_utc = flow_end_utc.dt.tz_localize(None)

    # --- Prepare alert timestamps (make tz-naive) ---
    alert_ts_naive = alerts["timestamp"]
    if alert_ts_naive.dt.tz is not None:
        alert_ts_naive = alert_ts_naive.dt.tz_localize(None)

    # --- Build direction-invariant join keys ---
    logger.info("Building join keys for vectorized matching...")

    # Flow join keys
    flows["_join_key"] = [
        _make_join_key(r["Src IP"], r["Dst IP"], r["Src Port"], r["Dst Port"], r["Protocol"])
        for _, r in flows[["Src IP", "Dst IP", "Src Port", "Dst Port", "Protocol"]].iterrows()
    ]
    flows["_flow_start_utc"] = flow_start_utc.values
    flows["_flow_end_utc"] = flow_end_utc.values

    # Alert join keys (vectorized with numpy)
    a_ips = np.column_stack([alerts["src_ip"].values, alerts["dest_ip"].values])
    a_ports = np.column_stack([alerts["src_port"].values.astype(int), alerts["dest_port"].values.astype(int)])
    a_protos = alerts["proto"].str.upper().values

    alert_keys = []
    for i in range(len(alerts)):
        ips = sorted([str(a_ips[i, 0]), str(a_ips[i, 1])])
        ports = sorted([int(a_ports[i, 0]), int(a_ports[i, 1])])
        alert_keys.append(f"{ips[0]}|{ips[1]}|{ports[0]}|{ports[1]}|{a_protos[i]}")

    alert_classes = [classify_alert(s) for s in alerts["signature"].values]

    alerts_work = pd.DataFrame({
        "_join_key": alert_keys,
        "_alert_ts": alert_ts_naive.values,
        "_signature": alerts["signature"].values,
        "_signature_id": alerts["signature_id"].values,
        "_alert_class": alert_classes,
    })

    logger.info(
        f"Flow keys: {flows['_join_key'].nunique()} unique, "
        f"Alert keys: {alerts_work['_join_key'].nunique()} unique"
    )

    # --- Merge on join key to get candidate pairs ---
    logger.info("Merging alerts with flows on 5-tuple key...")
    flow_cols = flows[["_join_key", "_flow_start_utc", "_flow_end_utc"]].copy()
    flow_cols["_flow_idx"] = flows.index

    merged = alerts_work.merge(flow_cols, on="_join_key", how="inner")
    logger.info(f"Candidate pairs after 5-tuple merge: {len(merged):,}")

    if merged.empty:
        logger.warning("No 5-tuple matches found between alerts and flows")
        match_stats = {
            "total_alerts": len(alerts),
            "matched_alerts": 0,
            "unmatched_alerts": len(alerts),
            "match_rate": 0.0,
            "flows_with_alerts": 0,
            "total_flows": len(flows),
            "tz_offset_hours": tz_offset.total_seconds() / 3600,
            "tolerance_seconds": tolerance_seconds,
        }
        # Cleanup temp columns
        flows.drop(columns=["_join_key", "_flow_start_utc", "_flow_end_utc"], inplace=True)
        return flows, match_stats

    # --- Filter by timestamp ---
    # CIC timestamps have only minute precision, so round flow_start down
    # to the minute before subtracting tolerance.
    logger.info("Filtering by timestamp window...")
    merged["_alert_ts"] = pd.to_datetime(merged["_alert_ts"])
    merged["_flow_start_utc"] = pd.to_datetime(merged["_flow_start_utc"])
    merged["_flow_end_utc"] = pd.to_datetime(merged["_flow_end_utc"])

    flow_start_floored = merged["_flow_start_utc"].dt.floor("min")
    time_match = (
        (merged["_alert_ts"] >= flow_start_floored - tolerance) &
        (merged["_alert_ts"] <= merged["_flow_end_utc"] + tolerance)
    )
    matched = merged[time_match].copy()
    logger.info(f"Pairs after timestamp filter: {len(matched):,}")

    # --- Aggregate per flow ---
    # Track both all-alerts and security-only alerts per flow.
    flows["suricata_security_detected"] = False
    flows["suricata_security_signatures"] = [[] for _ in range(len(flows))]

    if not matched.empty:
        # Group by flow index and aggregate signatures
        grouped = matched.groupby("_flow_idx").agg(
            alert_count=("_signature", "count"),
            signatures=("_signature", list),
            signature_ids=("_signature_id", list),
            alert_classes=("_alert_class", list),
        )

        for flow_idx, row in grouped.iterrows():
            flows.at[flow_idx, "suricata_detected"] = True
            flows.at[flow_idx, "suricata_alert_count"] = row["alert_count"]
            flows.at[flow_idx, "suricata_signatures"] = row["signatures"]
            flows.at[flow_idx, "suricata_signature_ids"] = row["signature_ids"]
            # Security-only: at least one non-SURICATA signature
            sec_sigs = [
                s for s, c in zip(row["signatures"], row["alert_classes"])
                if c == "security"
            ]
            if sec_sigs:
                flows.at[flow_idx, "suricata_security_detected"] = True
                flows.at[flow_idx, "suricata_security_signatures"] = sec_sigs

    # --- Compute match stats ---
    # Count unique alerts that matched (deduplicated by key+timestamp+sig)
    if not matched.empty:
        deduped = matched.drop_duplicates(subset=["_join_key", "_alert_ts", "_signature"])
        n_matched_alerts = len(deduped)
        n_matched_security = (deduped["_alert_class"] == "security").sum()
        n_matched_anomaly = (deduped["_alert_class"] == "protocol_anomaly").sum()
    else:
        n_matched_alerts = 0
        n_matched_security = 0
        n_matched_anomaly = 0

    total_alerts = len(alerts)
    n_total_security = sum(1 for c in alert_classes if c == "security")
    n_total_anomaly = total_alerts - n_total_security
    unmatched_alerts = total_alerts - min(n_matched_alerts, total_alerts)
    match_rate = n_matched_alerts / total_alerts if total_alerts > 0 else 0.0

    # Cleanup temp columns
    flows.drop(columns=["_join_key", "_flow_start_utc", "_flow_end_utc"], inplace=True)

    logger.info(
        f"Alert matching complete: "
        f"{n_matched_alerts}/{total_alerts} matched ({match_rate:.1%}), "
        f"{unmatched_alerts} unmatched"
    )
    logger.info(
        f"  Security alerts: {n_matched_security}/{n_total_security} matched"
    )
    logger.info(
        f"  Protocol anomaly alerts: {n_matched_anomaly}/{n_total_anomaly} matched"
    )
    logger.info(
        f"Flows with any Suricata alert: "
        f"{flows['suricata_detected'].sum()}/{len(flows)}"
    )
    logger.info(
        f"Flows with security alert: "
        f"{flows['suricata_security_detected'].sum()}/{len(flows)}"
    )

    match_stats = {
        "total_alerts": total_alerts,
        "matched_alerts": int(n_matched_alerts),
        "unmatched_alerts": int(unmatched_alerts),
        "match_rate": round(match_rate, 4),
        "flows_with_alerts": int(flows["suricata_detected"].sum()),
        "flows_with_security_alerts": int(flows["suricata_security_detected"].sum()),
        "total_flows": len(flows),
        "tz_offset_hours": tz_offset.total_seconds() / 3600,
        "tolerance_seconds": tolerance_seconds,
        "alert_breakdown": {
            "total_security": int(n_total_security),
            "total_protocol_anomaly": int(n_total_anomaly),
            "matched_security": int(n_matched_security),
            "matched_protocol_anomaly": int(n_matched_anomaly),
        },
    }

    if match_rate < 0.5:
        logger.error(
            f"ALERT: Match rate is {match_rate:.1%} (< 50%). "
            f"This suggests a problem with 5-tuple or timestamp matching. "
            f"Check timezone offset and column mapping."
        )

    return flows, match_stats
