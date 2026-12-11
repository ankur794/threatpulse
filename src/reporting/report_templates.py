"""Report templates and content helpers."""

from datetime import datetime

EXECUTIVE_SUMMARY_SECTIONS = [
    "Executive Overview",
    "Key Findings",
    "Threat Landscape",
    "Risk Assessment",
    "Recommendations",
]

FULL_REPORT_SECTIONS = [
    "Executive Overview",
    "Methodology",
    "Detection Summary",
    "Detailed Findings",
    "Threat Intelligence Correlation",
    "Risk Analysis",
    "Incident Timeline",
    "Affected Assets",
    "Recommendations",
    "Appendix",
]


def severity_description(severity: str) -> str:
    descriptions = {
        "Critical": "Immediate action required. Active exploitation detected with high confidence.",
        "High": "Urgent attention needed. Strong indicators of malicious activity.",
        "Medium": "Investigation recommended. Suspicious patterns detected.",
        "Low": "Monitor and log. Minor anomalies detected.",
        "Info": "Informational. Normal traffic with minor deviations.",
    }
    return descriptions.get(severity, "Unknown severity level.")


def attack_description(attack_type: str) -> str:
    descriptions = {
        "DDoS": "Distributed Denial of Service attack -high-volume traffic aimed at overwhelming target resources.",
        "PortScan": "Network reconnaissance -systematic probing of ports to identify running services.",
        "BruteForce": "Credential attack -repeated authentication attempts to guess valid credentials.",
        "Botnet": "Command & control communication -infected host communicating with botnet infrastructure.",
        "WebAttack": "Web application attack -exploitation attempts including SQL injection, XSS, or path traversal.",
    }
    return descriptions.get(attack_type, "Unknown attack type.")


def recommendation_for_attack(attack_type: str) -> str:
    recommendations = {
        "DDoS": "Deploy rate limiting and DDoS mitigation. Consider CDN-based protection. Block identified source IPs.",
        "PortScan": "Review firewall rules. Ensure unnecessary ports are closed. Implement port knocking for sensitive services.",
        "BruteForce": "Enforce account lockout policies. Implement MFA. Monitor failed login attempts.",
        "Botnet": "Isolate affected hosts. Scan for malware. Block C2 communication channels. Reset credentials.",
        "WebAttack": "Update WAF rules. Patch web application vulnerabilities. Review input validation and output encoding.",
    }
    return recommendations.get(attack_type, "Review security policies and monitor for further activity.")


def report_header() -> dict:
    return {
        "title": "ThreatPulse Incident Report",
        "organization": "Security Operations Center",
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "classification": "CONFIDENTIAL",
    }
