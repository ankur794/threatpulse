"""Static mapping of attack classes to MITRE ATT&CK techniques.

Covers both UNSW-NB15 (7 attack classes + Normal) and synthetic/CIC-IDS
(6 classes) attack types.
"""

MITRE_MAP = {
    # --- Synthetic / CIC-IDS classes ---
    "Reconnaissance": {
        "technique_id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "PortScan": {
        "technique_id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "DoS": {
        "technique_id": "T1498",
        "name": "Network Denial of Service",
        "tactic": "Impact",
        "url": "https://attack.mitre.org/techniques/T1498/",
    },
    "DDoS": {
        "technique_id": "T1498",
        "name": "Network Denial of Service",
        "tactic": "Impact",
        "url": "https://attack.mitre.org/techniques/T1498/",
    },
    "Exploits": {
        "technique_id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "url": "https://attack.mitre.org/techniques/T1190/",
    },
    "WebAttack": {
        "technique_id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "url": "https://attack.mitre.org/techniques/T1190/",
    },
    "Botnet": {
        "technique_id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1071/",
    },
    "BruteForce": {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    # --- UNSW-NB15 specific classes ---
    "Generic": {
        "technique_id": None,
        "name": "No direct ATT&CK mapping",
        "tactic": None,
        "url": None,
        "reason": "Generic is a catch-all UNSW-NB15 category covering signature-based detections without a specific technique.",
    },
    "Fuzzers": {
        "technique_id": None,
        "name": "No direct ATT&CK mapping",
        "tactic": None,
        "url": None,
        "reason": "Fuzzers send random data to discover vulnerabilities; no single ATT&CK technique applies.",
    },
    "Other": {
        "technique_id": None,
        "name": "No direct ATT&CK mapping",
        "tactic": None,
        "url": None,
        "reason": "Miscellaneous attacks that do not map to a single ATT&CK technique.",
    },
    # --- Benign / Normal classes ---
    "Normal": {
        "technique_id": None,
        "name": "No ATT&CK mapping (benign traffic)",
        "tactic": None,
        "url": None,
    },
    "Benign": {
        "technique_id": None,
        "name": "No ATT&CK mapping (benign traffic)",
        "tactic": None,
        "url": None,
    },
}

_DEFAULT_MAPPING = {
    "technique_id": None,
    "name": "Unknown attack class",
    "tactic": None,
    "url": None,
}


def get_mitre_mapping(attack_class: str) -> dict:
    """Return the MITRE ATT&CK mapping for an attack class.

    Returns a dict with keys: technique_id, name, tactic, url.
    Unknown classes return a default dict with technique_id=None.
    """
    return MITRE_MAP.get(attack_class, _DEFAULT_MAPPING)
