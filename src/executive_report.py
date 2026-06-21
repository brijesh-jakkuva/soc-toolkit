"""Executive Report — plain-English narrative for non-technical stakeholders.

Generates a Manager-ready summary of each incident: what happened, what we found,
what we did, and current status. No jargon, no MITRE technique IDs, no IP
addresses unless directly relevant to business risk.
"""
from __future__ import annotations

from dataclasses import dataclass

from soc.models import Incident, Severity, Status


@dataclass
class ExecutiveSummary:
    """Plain-English incident summary for non-technical audiences."""
    incident_id: str
    title: str
    what_happened: str
    what_we_found: list[str]
    what_we_did: list[str]
    current_status: str
    business_impact: str
    emoji: str  # traffic light

    def render(self) -> str:
        """Render as markdown block for Streamlit."""
        lines: list[str] = []
        w = lines.append

        w(f"### {self.incident_id} — {self.title}")
        w("")
        w(f"**Severity:** {self.emoji} {self.business_impact}")
        w("")
        w("**What happened**")
        w(self.what_happened)
        w("")
        w("**What we found**")
        for item in self.what_we_found:
            w(f"- {item}")
        w("")
        w("**What we did**")
        for item in self.what_we_did:
            w(f"- {item}")
        w("")
        w(f"**Current status:** {self.current_status}")
        w("")
        w("---")
        return "\n".join(lines)


def generate_summary(incident: Incident) -> ExecutiveSummary:
    """Build an executive summary from a pipeline Incident."""
    a = incident.alert
    rule_id = a.rule_id

    # Map rule families to plain-English narratives
    if rule_id == "SOC-AUTH-001":
        return _brute_force_narrative(incident)
    if rule_id == "SOC-MAIL-002":
        return _phishing_narrative(incident)
    if rule_id == "SOC-EDR-003":
        return _malware_narrative(incident)
    if rule_id == "SOC-NET-004":
        return _c2_narrative(incident)
    if rule_id == "SOC-NET-005":
        return _lateral_movement_narrative(incident)
    if rule_id == "SOC-CONF-006":
        return _suspicious_powershell_narrative(incident)
    if rule_id == "SOC-CONF-007":
        return _bulk_email_narrative(incident)

    # Fallback for unknown rules
    return _generic_narrative(incident)


def _status_emoji(status: Status) -> str:
    return {
        Status.CONTAINED: "🟢",
        Status.ESCALATED: "🟡",
        Status.CLOSED: "🟢",
        Status.TRIAGED: "🔵",
        Status.FALSE_POSITIVE: "⚪",
        Status.NEW: "🔵",
    }.get(status, "⚪")


def _severity_impact(severity: Severity) -> str:
    return {
        Severity.CRITICAL: "Critical — immediate business risk",
        Severity.HIGH: "High — potential data or system compromise",
        Severity.MEDIUM: "Medium — contained, limited exposure",
        Severity.LOW: "Low — minimal risk, routine response",
        Severity.INFO: "Info — no action required",
    }.get(severity, "Unknown")


def _brute_force_narrative(inc: Incident) -> ExecutiveSummary:
    a = inc.alert
    entity = a.entity
    # Count failed attempts from description
    desc = a.description
    return ExecutiveSummary(
        incident_id=inc.id,
        title=a.title,
        what_happened=(
            f"Our security system detected someone repeatedly trying to log into "
            f"the account '{entity}' using incorrect passwords. The attempts came "
            f"from an external source and briefly succeeded before our automated "
            f"controls responded."
        ),
        what_we_found=[
            f"Account targeted: {entity}",
            f"Attack source: external (known hostile network)",
            desc,
            "No evidence of data theft or further access confirmed.",
        ],
        what_we_did=[
            "Immediately locked the attacker's access to the account",
            "Forced a password reset and required new multi-factor authentication",
            "Blocked the attacker's network at our firewall",
            "Checked for any other accounts that may have been targeted",
        ],
        current_status=(
            "Account secured. User can log in with new credentials and MFA. "
            "No further risk from this incident."
        ),
        business_impact=_severity_impact(a.severity),
        emoji=_status_emoji(a.status),
    )


def _phishing_narrative(inc: Incident) -> ExecutiveSummary:
    a = inc.alert
    entity = a.entity
    return ExecutiveSummary(
        incident_id=inc.id,
        title=a.title,
        what_happened=(
            f"A deceptive email that appeared to be from IT support was delivered "
            f"to '{entity}'. The email contained a link to a fake login page designed "
            f"to steal credentials. The recipient clicked the link."
        ),
        what_we_found=[
            f"Recipient: {entity}",
            "Email claimed to be from IT support (sender was fraudulent)",
            "User clicked the malicious link",
            "URL led to a known credential-harvesting site",
        ],
        what_we_did=[
            "Reset the user's password and revoked all active sessions",
            "Purged the malicious email from all mailboxes in the organization",
            "Blocked the fraudulent website at our network perimeter",
            "Delivered targeted security awareness coaching to the user",
        ],
        current_status=(
            "Account secured. Email removed organization-wide. "
            "User has been coached to recognize similar attempts."
        ),
        business_impact=_severity_impact(a.severity),
        emoji=_status_emoji(a.status),
    )


def _malware_narrative(inc: Incident) -> ExecutiveSummary:
    a = inc.alert
    host = next((e.host for e in a.events if e.host), "an endpoint")
    return ExecutiveSummary(
        incident_id=inc.id,
        title=a.title,
        what_happened=(
            f"Our endpoint protection system detected malicious software on the "
            f"device '{host}'. The threat was identified as a trojan that could "
            f"give an attacker remote access to the device."
        ),
        what_we_found=[
            f"Device: {host}",
            f"User: {a.entity}",
            "Malicious process was blocked by Defender for Endpoint",
            "The threat was likely delivered via email or web browsing",
        ],
        what_we_did=[
            "Isolated the device from the network to prevent spread",
            "Initiated a full antivirus scan",
            "Recommended re-imaging the device to ensure complete cleanup",
            "Hunting for the same threat across all company devices",
        ],
        current_status=(
            "Device isolated. User has been provided a temporary replacement. "
            "Awaiting forensic scan results before reconnecting."
        ),
        business_impact=_severity_impact(a.severity),
        emoji=_status_emoji(a.status),
    )


def _c2_narrative(inc: Incident) -> ExecutiveSummary:
    a = inc.alert
    host = next((e.host for e in a.events if e.host), "an endpoint")
    dst = next((e.dst_ip for e in a.events if e.dst_ip), "unknown")
    return ExecutiveSummary(
        incident_id=inc.id,
        title=a.title,
        what_happened=(
            f"Our network monitoring detected the device '{host}' communicating "
            f"with an external server at regular intervals — a pattern consistent "
            f"with an attacker maintaining remote access (command and control)."
        ),
        what_we_found=[
            f"Device: {host}",
            f"Communication with known malicious server detected",
            "Traffic pattern indicates automated beaconing",
            "Likely post-exploitation activity from a prior compromise",
        ],
        what_we_did=[
            "Isolated the device and captured memory for forensic analysis",
            "Blocked the malicious server at our perimeter and proxy",
            "Investigated how the device was initially compromised",
            "Reset credentials used on the affected device",
        ],
        current_status=(
            "Device contained. Forensic investigation in progress. "
            "Initial access vector being traced."
        ),
        business_impact=_severity_impact(a.severity),
        emoji=_status_emoji(a.status),
    )


def _lateral_movement_narrative(inc: Incident) -> ExecutiveSummary:
    a = inc.alert
    entity = a.entity
    return ExecutiveSummary(
        incident_id=inc.id,
        title=a.title,
        what_happened=(
            f"Our system detected the account '{entity}' being used to access "
            f"multiple servers within a short timeframe — a pattern that indicates "
            f"an attacker may have stolen credentials and is moving through our network."
        ),
        what_we_found=[
            f"Account: {entity}",
            "Remote access to multiple servers in rapid succession",
            "Service installations detected on accessed hosts",
            "Consistent with credential theft and lateral movement",
        ],
        what_we_did=[
            "Disabled the compromised account and reset its credentials",
            "Isolated impacted servers for forensic review",
            "Checked for unauthorized new accounts or services",
            "Reviewed authentication logs to determine blast radius",
        ],
        current_status=(
            "Account disabled. Impacted servers isolated. "
            "Forensic review in progress to determine full scope."
        ),
        business_impact=_severity_impact(a.severity),
        emoji=_status_emoji(a.status),
    )


def _suspicious_powershell_narrative(inc: Incident) -> ExecutiveSummary:
    a = inc.alert
    host = next((e.host for e in a.events if e.host), "an endpoint")
    return ExecutiveSummary(
        incident_id=inc.id,
        title=a.title,
        what_happened=(
            f"Our system flagged a suspicious command being run on the device "
            f"'{host}'. The command appeared to be encoded PowerShell, which "
            f"attackers often use to hide their activity."
        ),
        what_we_found=[
            f"Device: {host}",
            f"User: {a.entity}",
            "Encoded PowerShell was detected",
            "The command was signed by a trusted Microsoft certificate",
            "Activity originated from an IT admin host during business hours",
        ],
        what_we_did=[
            "Verified the script signature and confirmed it is legitimate",
            "Confirmed with IT that this was routine patch management",
            "Marked as a false positive — no malicious activity",
        ],
        current_status=(
            "False positive confirmed. This was legitimate IT administration. "
            "No action required. Detection rule has been tuned to reduce similar noise."
        ),
        business_impact="Low — false positive, no actual risk",
        emoji="⚪",
    )


def _bulk_email_narrative(inc: Incident) -> ExecutiveSummary:
    a = inc.alert
    sender = a.events[0].get("sender", "internal sender") if a.events else "internal sender"
    recipients = a.events[0].get("recipients_count", 0) if a.events else 0
    return ExecutiveSummary(
        incident_id=inc.id,
        title=a.title,
        what_happened=(
            f"A bulk email was sent from '{sender}' to {recipients} employees. "
            f"Our system flagged it because mass emails with attachments can "
            f"sometimes be phishing attempts."
        ),
        what_we_found=[
            f"Sender: {sender} (internal, verified)",
            f"Recipients: {recipients} employees",
            "Email authentication (SPF, DKIM, DMARC) all passed",
            "No malicious links or payloads detected",
        ],
        what_we_did=[
            "Verified the sender is a legitimate internal account",
            "Confirmed email authentication was clean",
            "Marked as a false positive — routine internal communication",
        ],
        current_status=(
            "False positive confirmed. This was a legitimate bulk email. "
            "No action required."
        ),
        business_impact="Low — false positive, no actual risk",
        emoji="⚪",
    )


def _generic_narrative(inc: Incident) -> ExecutiveSummary:
    a = inc.alert
    return ExecutiveSummary(
        incident_id=inc.id,
        title=a.title,
        what_happened=(
            f"Our security system detected activity that matched detection rule "
            f"'{a.rule_id}'. The alert was investigated by the security team."
        ),
        what_we_found=[
            f"Entity: {a.entity}",
            f"Description: {a.description}",
        ],
        what_we_did=inc.timeline if inc.timeline else ["Investigation completed"],
        current_status=f"Status: {a.status.value}",
        business_impact=_severity_impact(a.severity),
        emoji=_status_emoji(a.status),
    )
