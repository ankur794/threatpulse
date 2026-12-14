"""Tests for src/evaluation/ modules: eve_parser, cic_labelled_loader, alert_matcher."""

import json
import tempfile
from pathlib import Path

import pandas as pd
import numpy as np
import pytest

from src.evaluation.eve_parser import parse_eve_alerts
from src.evaluation.cic_labelled_loader import (
    _detect_columns, _fix_12h_timestamps, PROTO_MAP,
)
from src.evaluation.alert_matcher import (
    _build_flow_index,
    classify_alert,
    match_alerts_to_flows,
    _detect_timezone_offset,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"


# ---------------------------------------------------------------------------
# eve_parser tests
# ---------------------------------------------------------------------------
class TestEveParser:
    def test_parse_sample_fixture(self):
        """Parse the sample eve.json fixture and verify alert extraction."""
        df = parse_eve_alerts(FIXTURES_DIR / "eve_sample.json")

        # 5 alert events out of 8 total lines
        assert len(df) == 5

        # Check columns
        expected_cols = {
            "timestamp", "src_ip", "dest_ip", "src_port", "dest_port",
            "proto", "signature", "signature_id", "category", "severity",
        }
        assert set(df.columns) == expected_cols

        # Timestamps should be parsed
        assert pd.api.types.is_datetime64_any_dtype(df["timestamp"])

        # Check specific alert values
        first = df.iloc[0]
        assert first["src_ip"] == "192.168.10.5"
        assert first["dest_ip"] == "205.174.165.73"
        assert first["src_port"] == 49200
        assert first["dest_port"] == 80
        assert first["proto"] == "TCP"
        assert first["signature_id"] == 2001219
        assert "Malware" in first["signature"] or "MALWARE" in first["signature"]

    def test_skips_non_alert_events(self):
        """Non-alert events (flow, dns, stats) should be skipped."""
        df = parse_eve_alerts(FIXTURES_DIR / "eve_sample.json")
        # The fixture has flow, dns, stats events that should not appear
        assert len(df) == 5  # Only 5 alerts out of 8 lines

    def test_empty_file(self):
        """Empty eve.json should return empty DataFrame."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            f.write("")
            f.flush()
            df = parse_eve_alerts(f.name)
        assert len(df) == 0
        assert list(df.columns) == [
            "timestamp", "src_ip", "dest_ip", "src_port", "dest_port",
            "proto", "signature", "signature_id", "category", "severity",
        ]

    def test_file_not_found(self):
        """Missing file should raise FileNotFoundError."""
        with pytest.raises(FileNotFoundError):
            parse_eve_alerts("/nonexistent/eve.json")

    def test_malformed_json_lines_skipped(self):
        """Lines with invalid JSON should be skipped gracefully."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            # One valid alert, one malformed line
            valid = {
                "timestamp": "2017-07-07T13:00:00+0000",
                "event_type": "alert",
                "src_ip": "1.2.3.4", "dest_ip": "5.6.7.8",
                "src_port": 80, "dest_port": 1234,
                "proto": "TCP",
                "alert": {
                    "signature": "Test Sig", "signature_id": 999,
                    "category": "Test", "severity": 1,
                },
            }
            f.write(json.dumps(valid) + "\n")
            f.write("this is not json\n")
            f.flush()
            df = parse_eve_alerts(f.name)
        assert len(df) == 1


# ---------------------------------------------------------------------------
# cic_labelled_loader tests
# ---------------------------------------------------------------------------
class TestCicLabelledLoader:
    def _make_sample_csv(self, tmp_path: Path) -> Path:
        """Create a minimal sample GeneratedLabelledFlows CSV."""
        csv_path = tmp_path / "Friday-WorkingHours.csv"
        # Mimic CIC CSV with leading spaces in column names
        data = {
            " Src IP": ["192.168.10.5", "192.168.10.8"],
            " Dst IP": ["205.174.165.73", "172.16.0.1"],
            " Src Port": [49200, 22],
            " Dst Port": [80, 51234],
            " Protocol": [6, 6],
            " Timestamp": ["7/7/2017 13:00", "7/7/2017 13:01"],
            " Flow Duration": [1000000, 500000],  # microseconds
            " Label": ["BENIGN", "Bot"],
            " Total Fwd Packets": [10, 5],
            " Total Backward Packets": [8, 3],
        }
        df = pd.DataFrame(data)
        df.to_csv(csv_path, index=False)
        return csv_path

    def test_column_whitespace_stripping(self, tmp_path):
        """Column names with leading spaces should be stripped."""
        csv_path = self._make_sample_csv(tmp_path)
        from src.evaluation.cic_labelled_loader import load_labelled_flows
        df = load_labelled_flows(csv_path)
        # After stripping, should have canonical names
        assert "Src IP" in df.columns
        assert "Dst IP" in df.columns
        assert " Src IP" not in df.columns

    def test_timestamp_parsing(self, tmp_path):
        """Timestamps should be parsed to datetime."""
        csv_path = self._make_sample_csv(tmp_path)
        from src.evaluation.cic_labelled_loader import load_labelled_flows
        df = load_labelled_flows(csv_path)
        assert pd.api.types.is_datetime64_any_dtype(df["Timestamp"])

    def test_5tuple_columns_present(self, tmp_path):
        """All 5-tuple columns should be present after loading."""
        csv_path = self._make_sample_csv(tmp_path)
        from src.evaluation.cic_labelled_loader import load_labelled_flows
        df = load_labelled_flows(csv_path)
        for col in ["Src IP", "Dst IP", "Src Port", "Dst Port", "Protocol"]:
            assert col in df.columns, f"Missing column: {col}"

    def test_protocol_mapping(self, tmp_path):
        """Numeric protocol values should be mapped to strings."""
        csv_path = self._make_sample_csv(tmp_path)
        from src.evaluation.cic_labelled_loader import load_labelled_flows
        df = load_labelled_flows(csv_path)
        # Protocol 6 should become TCP
        assert all(df["Protocol"].isin(["TCP", "UDP", "ICMP", "OTHER"]))

    def test_flow_end_computed(self, tmp_path):
        """flow_end column should be computed from Timestamp + Duration."""
        csv_path = self._make_sample_csv(tmp_path)
        from src.evaluation.cic_labelled_loader import load_labelled_flows
        df = load_labelled_flows(csv_path)
        assert "flow_end" in df.columns
        # flow_end should be after Timestamp
        assert (df["flow_end"] >= df["Timestamp"]).all()

    def test_detect_columns_missing(self):
        """_detect_columns should raise ValueError for missing required columns."""
        df = pd.DataFrame({"random_col": [1, 2]})
        with pytest.raises(ValueError, match="Missing required columns"):
            _detect_columns(df)


# ---------------------------------------------------------------------------
# alert_matcher tests
# ---------------------------------------------------------------------------
class TestAlertMatcher:
    def _make_alerts(self, rows: list[dict]) -> pd.DataFrame:
        """Create an alerts DataFrame."""
        df = pd.DataFrame(rows)
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
        return df

    def _make_flows(self, rows: list[dict]) -> pd.DataFrame:
        """Create a flows DataFrame with required columns."""
        df = pd.DataFrame(rows)
        df["Timestamp"] = pd.to_datetime(df["Timestamp"])
        df["Flow Duration"] = df.get("Flow Duration", 1000000)  # 1 second in us
        df["flow_end"] = df["Timestamp"] + pd.to_timedelta(df["Flow Duration"], unit="us")
        return df

    def test_exact_5tuple_match(self):
        """Alert with exact 5-tuple match should be detected."""
        alerts = self._make_alerts([{
            "timestamp": "2017-07-07T16:00:01Z",  # UTC = flow_time + 3h
            "src_ip": "192.168.10.5", "dest_ip": "205.174.165.73",
            "src_port": 49200, "dest_port": 80, "proto": "TCP",
            "signature": "Test Sig", "signature_id": 1000, "category": "Test", "severity": 1,
        }])
        flows = self._make_flows([{
            "Src IP": "192.168.10.5", "Dst IP": "205.174.165.73",
            "Src Port": 49200, "Dst Port": 80, "Protocol": "TCP",
            "Timestamp": "2017-07-07 13:00:00",  # ADT
            "Flow Duration": 5000000,  # 5 seconds
            "Label": "BENIGN",
        }])
        result, stats = match_alerts_to_flows(
            alerts, flows, tolerance_seconds=1.0,
            tz_offset=pd.Timedelta(hours=3),
        )
        assert bool(result.iloc[0]["suricata_detected"]) is True
        assert stats["matched_alerts"] == 1

    def test_reverse_direction_match(self):
        """Alert with src/dst swapped should still match."""
        alerts = self._make_alerts([{
            "timestamp": "2017-07-07T16:00:01Z",
            "src_ip": "205.174.165.73", "dest_ip": "192.168.10.5",  # swapped
            "src_port": 80, "dest_port": 49200,  # swapped
            "proto": "TCP",
            "signature": "Test Sig", "signature_id": 1000, "category": "Test", "severity": 1,
        }])
        flows = self._make_flows([{
            "Src IP": "192.168.10.5", "Dst IP": "205.174.165.73",
            "Src Port": 49200, "Dst Port": 80, "Protocol": "TCP",
            "Timestamp": "2017-07-07 13:00:00",
            "Flow Duration": 5000000,
            "Label": "Bot",
        }])
        result, stats = match_alerts_to_flows(
            alerts, flows, tolerance_seconds=1.0,
            tz_offset=pd.Timedelta(hours=3),
        )
        assert bool(result.iloc[0]["suricata_detected"]) is True

    def test_timestamp_outside_window_no_match(self):
        """Alert outside the flow's time window should not match."""
        alerts = self._make_alerts([{
            "timestamp": "2017-07-07T17:00:00Z",  # 1 hour after flow
            "src_ip": "192.168.10.5", "dest_ip": "205.174.165.73",
            "src_port": 49200, "dest_port": 80, "proto": "TCP",
            "signature": "Test Sig", "signature_id": 1000, "category": "Test", "severity": 1,
        }])
        flows = self._make_flows([{
            "Src IP": "192.168.10.5", "Dst IP": "205.174.165.73",
            "Src Port": 49200, "Dst Port": 80, "Protocol": "TCP",
            "Timestamp": "2017-07-07 13:00:00",
            "Flow Duration": 1000000,  # 1 second
            "Label": "BENIGN",
        }])
        result, stats = match_alerts_to_flows(
            alerts, flows, tolerance_seconds=1.0,
            tz_offset=pd.Timedelta(hours=3),
        )
        assert bool(result.iloc[0]["suricata_detected"]) is False
        assert stats["matched_alerts"] == 0

    def test_different_ips_no_match(self):
        """Alert with different IPs should not match any flow."""
        alerts = self._make_alerts([{
            "timestamp": "2017-07-07T16:00:01Z",
            "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2",
            "src_port": 49200, "dest_port": 80, "proto": "TCP",
            "signature": "Test Sig", "signature_id": 1000, "category": "Test", "severity": 1,
        }])
        flows = self._make_flows([{
            "Src IP": "192.168.10.5", "Dst IP": "205.174.165.73",
            "Src Port": 49200, "Dst Port": 80, "Protocol": "TCP",
            "Timestamp": "2017-07-07 13:00:00",
            "Flow Duration": 5000000,
            "Label": "BENIGN",
        }])
        result, stats = match_alerts_to_flows(
            alerts, flows, tolerance_seconds=1.0,
            tz_offset=pd.Timedelta(hours=3),
        )
        assert bool(result.iloc[0]["suricata_detected"]) is False

    def test_protocol_mismatch(self):
        """Alert with different protocol should not match."""
        alerts = self._make_alerts([{
            "timestamp": "2017-07-07T16:00:01Z",
            "src_ip": "192.168.10.5", "dest_ip": "205.174.165.73",
            "src_port": 49200, "dest_port": 80, "proto": "UDP",  # Different proto
            "signature": "Test Sig", "signature_id": 1000, "category": "Test", "severity": 1,
        }])
        flows = self._make_flows([{
            "Src IP": "192.168.10.5", "Dst IP": "205.174.165.73",
            "Src Port": 49200, "Dst Port": 80, "Protocol": "TCP",
            "Timestamp": "2017-07-07 13:00:00",
            "Flow Duration": 5000000,
            "Label": "BENIGN",
        }])
        result, stats = match_alerts_to_flows(
            alerts, flows, tolerance_seconds=1.0,
            tz_offset=pd.Timedelta(hours=3),
        )
        assert bool(result.iloc[0]["suricata_detected"]) is False

    def test_multiple_alerts_same_flow(self):
        """Multiple alerts matching the same flow should accumulate."""
        alerts = self._make_alerts([
            {
                "timestamp": "2017-07-07T16:00:01Z",
                "src_ip": "192.168.10.5", "dest_ip": "205.174.165.73",
                "src_port": 49200, "dest_port": 80, "proto": "TCP",
                "signature": "Sig A", "signature_id": 1000, "category": "Cat A", "severity": 1,
            },
            {
                "timestamp": "2017-07-07T16:00:02Z",
                "src_ip": "192.168.10.5", "dest_ip": "205.174.165.73",
                "src_port": 49200, "dest_port": 80, "proto": "TCP",
                "signature": "Sig B", "signature_id": 2000, "category": "Cat B", "severity": 2,
            },
        ])
        flows = self._make_flows([{
            "Src IP": "192.168.10.5", "Dst IP": "205.174.165.73",
            "Src Port": 49200, "Dst Port": 80, "Protocol": "TCP",
            "Timestamp": "2017-07-07 13:00:00",
            "Flow Duration": 5000000,
            "Label": "DDoS",
        }])
        result, stats = match_alerts_to_flows(
            alerts, flows, tolerance_seconds=1.0,
            tz_offset=pd.Timedelta(hours=3),
        )
        assert bool(result.iloc[0]["suricata_detected"]) is True
        assert result.iloc[0]["suricata_alert_count"] == 2
        assert len(result.iloc[0]["suricata_signatures"]) == 2

    def test_empty_alerts(self):
        """Empty alerts DataFrame should return flows with all False."""
        alerts = pd.DataFrame(columns=[
            "timestamp", "src_ip", "dest_ip", "src_port", "dest_port",
            "proto", "signature", "signature_id", "category", "severity",
        ])
        flows = self._make_flows([{
            "Src IP": "192.168.10.5", "Dst IP": "205.174.165.73",
            "Src Port": 49200, "Dst Port": 80, "Protocol": "TCP",
            "Timestamp": "2017-07-07 13:00:00",
            "Flow Duration": 1000000,
            "Label": "BENIGN",
        }])
        result, stats = match_alerts_to_flows(
            alerts, flows, tz_offset=pd.Timedelta(hours=3),
        )
        assert bool(result.iloc[0]["suricata_detected"]) is False

    def test_build_flow_index(self):
        """Index should group flows by IP/port/proto key."""
        flows = self._make_flows([
            {
                "Src IP": "1.2.3.4", "Dst IP": "5.6.7.8",
                "Src Port": 80, "Dst Port": 1234, "Protocol": "TCP",
                "Timestamp": "2017-07-07 13:00:00", "Flow Duration": 1000000,
                "Label": "BENIGN",
            },
            {
                "Src IP": "1.2.3.4", "Dst IP": "5.6.7.8",
                "Src Port": 80, "Dst Port": 1234, "Protocol": "TCP",
                "Timestamp": "2017-07-07 13:01:00", "Flow Duration": 1000000,
                "Label": "BENIGN",
            },
        ])
        index = _build_flow_index(flows)
        # Both flows should be under the same key
        key = (frozenset({"1.2.3.4", "5.6.7.8"}), frozenset({80, 1234}), "TCP")
        assert key in index
        assert len(index[key]) == 2


# ---------------------------------------------------------------------------
# 12-hour timestamp fix tests
# ---------------------------------------------------------------------------
class TestFix12hTimestamps:
    def test_hours_1_to_7_get_12_added(self):
        """Hours 1-7 should be shifted to 13-19 (PM working hours)."""
        ts = pd.to_datetime(pd.Series([
            "2017-07-07 01:30:00",
            "2017-07-07 03:57:00",
            "2017-07-07 07:00:00",
        ]))
        fixed = _fix_12h_timestamps(ts)
        assert fixed.iloc[0].hour == 13
        assert fixed.iloc[1].hour == 15
        assert fixed.iloc[2].hour == 19

    def test_hours_8_to_12_unchanged(self):
        """Hours 8-12 are morning and should not be changed."""
        ts = pd.to_datetime(pd.Series([
            "2017-07-07 08:00:00",
            "2017-07-07 10:30:00",
            "2017-07-07 12:00:00",
        ]))
        fixed = _fix_12h_timestamps(ts)
        assert fixed.iloc[0].hour == 8
        assert fixed.iloc[1].hour == 10
        assert fixed.iloc[2].hour == 12

    def test_hour_0_unchanged(self):
        """Hour 0 (midnight) should not be changed (edge case)."""
        ts = pd.to_datetime(pd.Series(["2017-07-07 00:00:00"]))
        fixed = _fix_12h_timestamps(ts)
        assert fixed.iloc[0].hour == 0

    def test_portscan_window(self):
        """PortScan at '1:55' should become 13:55 (within documented window)."""
        ts = pd.to_datetime(pd.Series(["7/7/2017 1:55"]), dayfirst=True)
        fixed = _fix_12h_timestamps(ts)
        assert fixed.iloc[0].hour == 13
        assert fixed.iloc[0].minute == 55

    def test_ddos_window(self):
        """DDoS at '3:57' should become 15:57 (within documented window)."""
        ts = pd.to_datetime(pd.Series(["7/7/2017 3:57"]), dayfirst=True)
        fixed = _fix_12h_timestamps(ts)
        assert fixed.iloc[0].hour == 15
        assert fixed.iloc[0].minute == 57

    def test_does_not_mutate_input(self):
        """The fix should return a new Series, not mutate the input."""
        ts = pd.to_datetime(pd.Series(["2017-07-07 03:00:00"]))
        original_hour = ts.iloc[0].hour
        _fix_12h_timestamps(ts)
        assert ts.iloc[0].hour == original_hour


# ---------------------------------------------------------------------------
# classify_alert tests
# ---------------------------------------------------------------------------
class TestClassifyAlert:
    def test_suricata_prefix_is_anomaly(self):
        assert classify_alert("SURICATA TCPv4 invalid checksum") == "protocol_anomaly"
        assert classify_alert("SURICATA STREAM CLOSEWAIT FIN out of window") == "protocol_anomaly"

    def test_et_prefix_is_security(self):
        assert classify_alert("ET SCAN Behavioral Unusual Port") == "security"
        assert classify_alert("ET INFO GNU/Linux APT User-Agent") == "security"
        assert classify_alert("ET DNS Query to a *.pw domain") == "security"

    def test_other_signatures_are_security(self):
        assert classify_alert("GPL ATTACK_RESPONSE id check") == "security"
        assert classify_alert("Custom Rule Detection") == "security"
