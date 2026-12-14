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
        "DoS": "Denial of Service attack - traffic aimed at disrupting service availability.",
        "Exploits": "Exploitation of known vulnerabilities in network services or applications.",
        "Fuzzers": "Fuzz testing traffic - random or malformed data sent to discover input-handling flaws.",
        "Generic": "Generic signature-based detection - matches broad UNSW-NB15 attack signatures.",
        "Reconnaissance": "Network reconnaissance - scanning and probing to map target infrastructure.",
        "Other": "Miscellaneous attack traffic that does not fall into a specific category.",
        "Normal": "Normal traffic - no malicious activity detected.",
    }
    return descriptions.get(attack_type, "Unknown attack type.")


def recommendation_for_attack(attack_type: str) -> str:
    recommendations = {
        "DDoS": "Deploy rate limiting and DDoS mitigation. Consider CDN-based protection. Block identified source IPs.",
        "PortScan": "Review firewall rules. Ensure unnecessary ports are closed. Implement port knocking for sensitive services.",
        "BruteForce": "Enforce account lockout policies. Implement MFA. Monitor failed login attempts.",
        "Botnet": "Isolate affected hosts. Scan for malware. Block C2 communication channels. Reset credentials.",
        "WebAttack": "Update WAF rules. Patch web application vulnerabilities. Review input validation and output encoding.",
        "DoS": "Implement rate limiting. Deploy traffic scrubbing. Consider upstream filtering and auto-scaling.",
        "Exploits": "Patch vulnerable services. Review network segmentation. Deploy IPS signatures for known CVEs.",
        "Fuzzers": "Harden input validation. Enable WAF fuzzing-pattern rules. Monitor for follow-up exploitation.",
        "Generic": "Review IDS/IPS signatures. Investigate triggering traffic. Update detection rules.",
        "Reconnaissance": "Restrict ICMP and unused ports. Deploy honeypots. Monitor for follow-up exploitation after scans.",
        "Other": "Investigate the flagged traffic. Correlate with threat intelligence. Update detection rules as needed.",
        "Normal": "No action required - traffic classified as benign.",
    }
    return recommendations.get(attack_type, "Review security policies and monitor for further activity.")


def report_header() -> dict:
    return {
        "title": "ThreatPulse Incident Report",
        "organization": "Security Operations Center",
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "classification": "CONFIDENTIAL",
    }
