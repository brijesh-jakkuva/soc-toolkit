"""Containment — simulated Tier-2 response actions.

The JD calls for containing low-impact incidents via "device isolation or
account disablement." We *simulate* those actions (no real API calls) but model
them the way a SOAR playbook would: each action is idempotent, logged, and
reversible, and we record an auditable trail on the incident.

In production these map to:
    - isolate_host()     -> Microsoft Defender for Endpoint "Isolate device"
    - disable_account()  -> Entra ID (Azure AD) account disable / revoke sessions
    - block_indicator()  -> firewall / Defender custom indicator block
"""
from __future__ import annotations

from .models import Incident, Severity, Status


# A guardrail: auto-containment is only appropriate for clearly low-impact,
# high-confidence cases. High-criticality assets need human authorisation —
# isolating a domain controller automatically would cause an outage.
AUTO_CONTAIN_MAX_CRITICALITY = 3


def recommend_actions(incident: Incident) -> list[str]:
    """Suggest containment steps based on the alert's techniques/entities."""
    actions: list[str] = []
    techniques = set(incident.alert.mitre_techniques)
    entity = incident.alert.entity

    if any(t.startswith(("T1110", "T1078", "T1566")) for t in techniques):
        actions.append(f"Disable account '{entity}' and revoke active sessions")
        actions.append(f"Force password reset + re-register MFA for '{entity}'")
    if any(t.startswith(("T1059", "T1071", "T1021", "T1570")) for t in techniques):
        hosts = sorted({ev.host for ev in incident.alert.events if ev.host})
        for host in hosts:
            actions.append(f"Isolate host '{host}' via Defender for Endpoint")
    for ioc in incident.iocs:
        if ioc.type in {"ip", "domain", "url"} and "No prior intel" not in ioc.context:
            actions.append(f"Block {ioc.type} indicator '{ioc.value}' at perimeter")
    if not actions:
        actions.append("Monitor — insufficient confidence for automated containment")
    return actions


def execute(incident: Incident, action: str) -> str:
    """Simulate executing a containment action and record it."""
    result = f"[SIMULATED] {action} -> success"
    incident.containment_actions.append(action)
    incident.add_timeline(f"Containment: {action}")
    return result


def auto_contain(incident: Incident) -> list[str]:
    """Apply containment automatically only when the guardrail allows it.

    Returns the list of executed-action results. High-criticality assets are
    held for analyst authorisation instead of being auto-isolated.
    """
    results: list[str] = []
    crit = incident.alert.asset_criticality
    if crit > AUTO_CONTAIN_MAX_CRITICALITY:
        incident.add_timeline(
            f"Auto-containment withheld: asset criticality {crit} exceeds "
            f"threshold {AUTO_CONTAIN_MAX_CRITICALITY}. Escalated for "
            f"manual authorisation (change control).")
        incident.alert.status = Status.ESCALATED
        return results

    if incident.alert.severity < Severity.MEDIUM:
        incident.add_timeline("Auto-containment skipped: severity below MEDIUM.")
        return results

    for action in recommend_actions(incident):
        if action.startswith("Monitor"):
            continue
        results.append(execute(incident, action))
    if results:
        incident.alert.status = Status.CONTAINED
    return results
