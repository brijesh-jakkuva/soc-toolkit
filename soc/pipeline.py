"""Pipeline — wires the SOC stages into one analyst workflow.

    ingest -> detect -> triage -> (per alert) enrich -> investigate ->
    contain -> report

This is the spine of the project; each stage lives in its own module so the
flow reads like the runbook an analyst follows.
"""
from __future__ import annotations

from pathlib import Path

from . import detection, enrichment, containment, reporting
from .ingest import load_events
from .triage import triage
from .models import Alert, Incident, Severity


def build_incident(alert: Alert) -> Incident:
    """Promote a triaged alert into an investigated, contained incident."""
    incident = Incident(alert=alert)
    incident.add_timeline(
        f"Alert {alert.id} raised by rule {alert.rule_id} "
        f"(severity={alert.severity.label}, confidence={alert.confidence:.0%}).")

    # --- enrich / investigate (Tier 2) ---
    incident.iocs = enrichment.extract_iocs(alert)
    incident.add_timeline(
        f"Extracted {len(incident.iocs)} IOC(s); mapped to MITRE "
        f"{enrichment.attack_context(alert) or 'n/a'}.")

    # Escalate from Tier 1 -> Tier 2 when severity warrants investigation
    incident.tier = 2 if alert.severity >= Severity.HIGH else 1

    # --- root cause + recommendations (rule-specific heuristics) ---
    incident.root_cause, incident.recommendations = _analyse(alert)

    # --- containment (guardrailed auto-contain) ---
    containment.auto_contain(incident)

    return incident


def _analyse(alert: Alert) -> tuple[str, list[str]]:
    """Best-effort root-cause + remediation per detection family."""
    rid = alert.rule_id
    if rid == "SOC-AUTH-001":
        return (
            "Credential attack against internet-facing authentication; weak/"
            "reused password and/or missing MFA enabled the attempt.",
            ["Enforce MFA for all users (Conditional Access)",
             "Enable Entra ID smart lockout and block legacy authentication",
             "Add the source IP to the threat-intel block list",
             "Review sign-in logs for other targeted accounts"],
        )
    if rid == "SOC-MAIL-002":
        return (
            "User received and interacted with a phishing email that bypassed "
            "mail filtering.",
            ["Purge the email from all mailboxes (Defender for O365 / soft delete)",
             "Reset credentials + revoke tokens for the affected user",
             "Tune the mail rule / add sender + URL to block lists",
             "Deliver targeted phishing-awareness coaching"],
        )
    if rid == "SOC-EDR-003":
        return (
            "Malicious code executed (or was blocked) on the endpoint; likely "
            "delivered via phishing, drive-by, or removable media.",
            ["Run full AV scan + collect forensic triage package",
             "Re-image the host if persistence is confirmed",
             "Hunt for the same hash/behaviour across the fleet",
             "Patch the exploited software/vector"],
        )
    if rid == "SOC-NET-004":
        return (
            "Endpoint exhibiting beaconing consistent with active C2 — probable "
            "post-exploitation implant.",
            ["Isolate host and capture memory before reboot",
             "Block C2 IP/domain at perimeter and proxy",
             "Identify initial access vector and scope lateral movement",
             "Reset credentials used on the affected host"],
        )
    if rid == "SOC-NET-005":
        return (
            "Valid account used for remote access across multiple hosts — "
            "indicates credential theft and lateral movement.",
            ["Disable the account and reset credentials",
             "Isolate impacted hosts; check for new local admins / services",
             "Review DC logs for Kerberos/NTLM anomalies (pass-the-hash)",
             "Scope blast radius via authentication graph"],
        )
    return ("Root cause undetermined — requires manual investigation.",
            ["Escalate to Tier 2 for manual analysis"])


def run_file(path: str | Path) -> tuple[list[Alert], list[Incident]]:
    """Full pipeline over one log file. Returns (triaged_queue, incidents)."""
    events = load_events(path)
    raw_alerts = detection.run_all(events)
    queue = triage(raw_alerts)
    incidents = [build_incident(a) for a in queue]
    return queue, incidents
