"""MITRE ATT&CK Enterprise matrix — visual data for the coverage heat map.

Maps every tactic to its column index and every technique in our detection
catalogue to its position in the matrix. Used by the dashboard to render a
heat map showing which techniques are covered and which are gaps.
"""
from __future__ import annotations

import pandas as pd

# Ordered left-to-right as they appear on the MITRE ATT&CK Enterprise matrix.
TACTICS = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]

# Techniques our detections cover, mapped to (tactic, technique_id, technique_name).
OUR_TECHNIQUES = [
    ("Credential Access", "T1110", "Brute Force"),
    ("Credential Access", "T1110.003", "Password Spraying"),
    ("Initial Access", "T1566", "Phishing"),
    ("Initial Access", "T1566.002", "Spearphishing Link"),
    ("Execution", "T1059", "Command and Scripting Interpreter"),
    ("Execution", "T1059.001", "PowerShell"),
    ("Command and Control", "T1071", "Application Layer Protocol"),
    ("Command and Control", "T1071.001", "Web Protocols"),
    ("Lateral Movement", "T1021", "Remote Services"),
    ("Lateral Movement", "T1021.002", "SMB/Windows Admin Shares"),
    ("Lateral Movement", "T1570", "Lateral Tool Transfer"),
    ("Defense Evasion", "T1078", "Valid Accounts"),
]

# Recommended detections for tactics we don't yet cover.
# Drives the "Detection Roadmap" section of the gap analysis tab.
# Priority: HIGH = active attack vector, MEDIUM = important, LOW = nice-to-have.
GAP_RECOMMENDATIONS: dict[str, list[dict]] = {
    "Reconnaissance": [
        {"technique": "T1595", "name": "Active Scans", "priority": "LOW",
         "description": "Scan firewall/IDS logs for port sweeps from external IPs."},
    ],
    "Resource Development": [
        {"technique": "T1583", "name": "Acquire Infrastructure", "priority": "LOW",
         "description": "Monitor for newly registered domains matching company brand."},
    ],
    "Persistence": [
        {"technique": "T1053.005", "name": "Scheduled Task", "priority": "HIGH",
         "description": "Detect scheduled task creation by non-admin users on workstations."},
        {"technique": "T1136", "name": "Create Account", "priority": "HIGH",
         "description": "Alert on new local/domain accounts created outside IT change windows."},
    ],
    "Privilege Escalation": [
        {"technique": "T1548", "name": "Abuse Elevation Control", "priority": "MEDIUM",
         "description": "Detect UAC bypass attempts and token impersonation."},
    ],
    "Discovery": [
        {"technique": "T1087", "name": "Account Discovery", "priority": "MEDIUM",
         "description": "Alert on net user / enum commands from non-admin hosts."},
        {"technique": "T1046", "name": "Network Service Discovery", "priority": "MEDIUM",
         "description": "Detect port scanning and service enumeration internally."},
    ],
    "Collection": [
        {"technique": "T1005", "name": "Data from Local System", "priority": "LOW",
         "description": "Monitor for bulk file access patterns on file servers."},
    ],
    "Exfiltration": [
        {"technique": "T1041", "name": "Exfiltration Over C2", "priority": "HIGH",
         "description": "Detect large outbound data transfers to unknown external IPs."},
        {"technique": "T1567", "name": "Exfiltration to Cloud Storage", "priority": "MEDIUM",
         "description": "Alert on uploads to unsanctioned cloud storage (personal Dropbox, etc.)."},
    ],
    "Impact": [
        {"technique": "T1486", "name": "Data Encrypted for Impact", "priority": "MEDIUM",
         "description": "Detect ransomware-like bulk file encryption patterns."},
    ],
}


def coverage_matrix() -> pd.DataFrame:
    """Return a tactics × 1 DataFrame showing technique count per tactic.

    For a proper heat map we need a grid. Each row is a tactic; each column
    is a technique under that tactic. Value = 1 if we have a detection, 0 if not.
    """
    # Group techniques by tactic
    tactic_techs: dict[str, list[tuple[str, str]]] = {}
    for tactic, tid, name in OUR_TECHNIQUES:
        tactic_techs.setdefault(tactic, []).append((tid, name))

    rows = []
    for tactic in TACTICS:
        row = {"tactic": tactic}
        techs = tactic_techs.get(tactic, [])
        for i, (tid, name) in enumerate(techs):
            row[f"{tid}\n{name}"] = 1
        rows.append(row)

    df = pd.DataFrame(rows).set_index("tactic").fillna(0).astype(int)
    return df


def all_technique_ids() -> list[str]:
    """All technique IDs in our catalogue (flat list)."""
    return [tid for _, tid, _ in OUR_TECHNIQUES]


def technique_table() -> pd.DataFrame:
    """DataFrame of covered techniques for the detail table."""
    rows = [{"tactic": t[0], "technique_id": t[1], "technique_name": t[2]}
            for t in OUR_TECHNIQUES]
    return pd.DataFrame(rows)
