"""Reporting — produce the incident record the SOC documents and hands off.

Two outputs:
    - to_dict():    a structured record suitable for an incident-management
                    system / ticketing API (JSON-serialisable).
    - render():     a human-readable summary an analyst pastes into the ticket
                    or status update to the Manager, Cybersecurity.
"""
from __future__ import annotations

from .models import Incident
from . import mitre


def to_dict(incident: Incident) -> dict:
    a = incident.alert
    return {
        "incident_id": incident.id,
        "alert_id": a.id,
        "rule_id": a.rule_id,
        "title": a.title,
        "severity": a.severity.label,
        "status": a.status.value,
        "tier": incident.tier,
        "entity": a.entity,
        "asset_criticality": a.asset_criticality,
        "confidence": a.confidence,
        "priority_score": a.priority_score,
        "mitre": [
            {"id": t, "tactic": (mitre.describe(t).tactic if mitre.describe(t) else "?"),
             "name": (mitre.describe(t).name if mitre.describe(t) else t)}
            for t in a.mitre_techniques
        ],
        "iocs": [{"type": i.type, "value": i.value, "context": i.context}
                 for i in incident.iocs],
        "timeline": incident.timeline,
        "containment_actions": incident.containment_actions,
        "root_cause": incident.root_cause,
        "recommendations": incident.recommendations,
        "event_count": len(a.events),
    }


def render(incident: Incident) -> str:
    """Human-readable incident summary (markdown-ish plain text)."""
    a = incident.alert
    lines: list[str] = []
    w = lines.append

    w("=" * 70)
    w(f"INCIDENT {incident.id}  |  {a.title}")
    w("=" * 70)
    w(f"Alert ID         : {a.id}  (rule {a.rule_id})")
    w(f"Severity         : {a.severity.label}    Status: {a.status.value}")
    w(f"Tier             : {incident.tier}")
    w(f"Primary entity   : {a.entity}")
    w(f"Asset criticality: {a.asset_criticality}/5")
    w(f"Confidence       : {a.confidence:.0%}")
    w(f"Priority score   : {a.priority_score}")
    w("")
    w(f"Description      : {a.description}")
    w("")
    w("MITRE ATT&CK     :")
    for t in a.mitre_techniques:
        td = mitre.describe(t)
        if td:
            w(f"   - {t}  {td.tactic} -> {td.name}")
            w(f"       {td.description}")
    w("")
    w(f"Indicators of Compromise ({len(incident.iocs)}):")
    if incident.iocs:
        for i in incident.iocs:
            w(f"   - [{i.type:8}] {i.value}")
            if i.context:
                w(f"       intel: {i.context}")
    else:
        w("   (none extracted)")
    w("")
    if incident.root_cause:
        w(f"Root cause       : {incident.root_cause}")
        w("")
    w("Investigation timeline:")
    for step in incident.timeline:
        w(f"   - {step}")
    w("")
    w("Containment actions:")
    if incident.containment_actions:
        for step in incident.containment_actions:
            w(f"   [x] {step}")
    else:
        w("   (none taken — see timeline for rationale)")
    w("")
    w("Recommendations / remediation:")
    for rec in incident.recommendations:
        w(f"   - {rec}")
    w("=" * 70)
    return "\n".join(lines)


def render_queue(alerts: list) -> str:
    """Render the triaged alert queue as a SOC dashboard-style table."""
    lines: list[str] = []
    w = lines.append
    w("")
    w(f"{'PRIORITY':>8}  {'SEVERITY':<9} {'STATUS':<14} {'RULE':<13} "
      f"{'ENTITY':<18} TITLE")
    w("-" * 100)
    for a in alerts:
        w(f"{a.priority_score:>8}  {a.severity.label:<9} {a.status.value:<14} "
          f"{a.rule_id:<13} {a.entity:<18} {a.title}")
    w("-" * 100)
    w(f"{len(alerts)} alert(s) in queue (sorted by priority)")
    return "\n".join(lines)
