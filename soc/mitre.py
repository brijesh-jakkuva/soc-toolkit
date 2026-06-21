"""A small slice of the MITRE ATT&CK Enterprise matrix.

Mapping alerts to ATT&CK is core SOC practice: it gives every analyst a shared
vocabulary, drives detection-coverage discussions, and structures purple-team
exercises. We only include the techniques used by our scenarios.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str
    description: str


ATTACK: dict[str, Technique] = {
    "T1110": Technique(
        "T1110", "Brute Force", "Credential Access",
        "Adversaries guess passwords via spraying, stuffing, or repeated attempts."),
    "T1110.003": Technique(
        "T1110.003", "Password Spraying", "Credential Access",
        "A few common passwords tried across many accounts to avoid lockout."),
    "T1566": Technique(
        "T1566", "Phishing", "Initial Access",
        "Adversaries send malicious emails to elicit clicks or credentials."),
    "T1566.002": Technique(
        "T1566.002", "Spearphishing Link", "Initial Access",
        "A link in an email leads to a credential-harvesting or malware site."),
    "T1059": Technique(
        "T1059", "Command and Scripting Interpreter", "Execution",
        "Adversaries abuse shells (PowerShell, cmd, bash) to run code."),
    "T1059.001": Technique(
        "T1059.001", "PowerShell", "Execution",
        "Encoded/obfuscated PowerShell used to execute payloads."),
    "T1071": Technique(
        "T1071", "Application Layer Protocol", "Command and Control",
        "C2 traffic blends into web protocols (HTTP/HTTPS/DNS)."),
    "T1071.001": Technique(
        "T1071.001", "Web Protocols", "Command and Control",
        "Beaconing over HTTP(S) to an attacker-controlled server."),
    "T1021": Technique(
        "T1021", "Remote Services", "Lateral Movement",
        "Adversaries use valid accounts over RDP/SMB/WinRM to move laterally."),
    "T1021.002": Technique(
        "T1021.002", "SMB/Windows Admin Shares", "Lateral Movement",
        "Use of ADMIN$/C$ shares with stolen credentials/hashes."),
    "T1570": Technique(
        "T1570", "Lateral Tool Transfer", "Lateral Movement",
        "Copying tools/payloads between systems inside the network."),
    "T1078": Technique(
        "T1078", "Valid Accounts", "Defense Evasion",
        "Use of legitimate credentials to blend in and evade detection."),
}


def describe(technique_id: str) -> Technique | None:
    """Return the Technique for an ID, tolerating sub-technique lookups."""
    if technique_id in ATTACK:
        return ATTACK[technique_id]
    parent = technique_id.split(".")[0]
    return ATTACK.get(parent)


def summarise(technique_ids: list[str]) -> str:
    """Human-readable 'Tactic: Technique' list for reports."""
    parts = []
    for tid in technique_ids:
        t = describe(tid)
        if t:
            parts.append(f"{tid} ({t.tactic} → {t.name})")
        else:
            parts.append(tid)
    return "; ".join(parts)
