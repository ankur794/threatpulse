"""Data schemas for the ThreatPulse pipeline."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class AttackType(str, Enum):
    """Synthetic demo mode attack types."""
    BENIGN = "Benign"
    DDOS = "DDoS"
    PORTSCAN = "PortScan"
    BRUTEFORCE = "BruteForce"
    BOTNET = "Botnet"
    WEBATTACK = "WebAttack"


class UNSWAttackType(str, Enum):
    """UNSW-NB15 attack categories (7-class grouping)."""
    NORMAL = "Normal"
    DOS = "DoS"
    EXPLOITS = "Exploits"
    FUZZERS = "Fuzzers"
    GENERIC = "Generic"
    RECONNAISSANCE = "Reconnaissance"
    OTHER = "Other"  # Analysis + Backdoor + Shellcode + Worms


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


@dataclass
class NetworkFlow:
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    duration: float
    total_fwd_packets: int
    total_bwd_packets: int
    total_fwd_bytes: int
    total_bwd_bytes: int
    fwd_packets_per_sec: float
    bwd_packets_per_sec: float
    flow_bytes_per_sec: float
    flow_packets_per_sec: float
    fwd_iat_mean: float
    bwd_iat_mean: float
    fin_flag_count: int
    syn_flag_count: int
    rst_flag_count: int
    psh_flag_count: int
    ack_flag_count: int
    label: str = "Benign"


@dataclass
class DetectionResult:
    flow_id: str
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    anomaly_score: float
    predicted_label: str
    classification_confidence: float
    intel_score: float
    frequency_score: float
    risk_score: float
    severity: str
    attack_type: str
    true_label: Optional[str] = None


@dataclass
class Alert:
    alert_id: str
    timestamp: datetime
    src_ip: str
    dst_ip: str
    severity: str
    risk_score: float
    attack_type: str
    description: str
    detection_ids: list[str] = field(default_factory=list)
    intel_matches: list[dict] = field(default_factory=list)
    acknowledged: bool = False


@dataclass
class ThreatIntelRecord:
    ip: str
    pulse_count: int
    pulse_names: list[str]
    threat_score: float
    tags: list[str]
    countries: list[str]
    last_updated: datetime
    source: str = "OTX"
