"""Detection engine.

Each detection is a small function that inspects a stream of normalised events
and emits zero or more Alerts. This is the Python equivalent of a Sigma rule or
a Sentinel scheduled-analytics rule (see detections/ for the declarative
versions of the same logic).

Design notes for the interview:
- Detections are *stateless* over the batch and *composable* — the registry
  pattern means adding a rule is one decorator, mirroring how a SOC continually
  onboards new detections.
- Each rule documents the MITRE technique it covers so we can reason about
  detection coverage (a purple-team conversation).
"""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Callable

from .models import Alert, Event, Severity

# --- rule registry -----------------------------------------------------------
RULES: list[Callable[[list[Event]], list[Alert]]] = []


def rule(fn: Callable[[list[Event]], list[Alert]]) -> Callable:
    """Register a detection function."""
    RULES.append(fn)
    return fn


def run_all(events: list[Event]) -> list[Alert]:
    """Execute every registered detection against the event batch."""
    alerts: list[Alert] = []
    for detector in RULES:
        alerts.extend(detector(events))
    return alerts


def run_all_with_fp(events: list[Event]) -> list[dict]:
    """Run every detection and return BOTH suppressed FP alerts and real alerts.

    Returns a list of dicts:
        {"alert": Alert, "suppressed": bool, "reason": str}

    Used by the FP Test Lab to show what the system *would* have flagged
    before FP heuristics suppressed it. This is the "before tuning" view.
    """
    results: list[dict] = []

    # Run each detector individually so we can wrap results
    for detector in RULES:
        raw_alerts = detector(events)
        for a in raw_alerts:
            results.append({"alert": a, "suppressed": False, "reason": ""})

    # Now re-run with FP heuristics disabled to find suppressed alerts.
    # We do this by checking each rule's FP conditions manually.
    fp_alerts = _find_suppressed_alerts(events)
    for fp in fp_alerts:
        results.append(fp)

    return results


def _find_suppressed_alerts(events: list[Event]) -> list[dict]:
    """Find alerts that FP heuristics would have suppressed.

    Mirrors the FP logic in each detection rule to show what was filtered.
    """
    suppressed: list[dict] = []

    # --- SOC-AUTH-001: VPN/travel brute force ---
    WINDOW = timedelta(minutes=10)
    THRESHOLD = 5
    failures: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        if ev.event_type == "signin" and ev.action == "failure":
            failures[ev.user or ev.src_ip or "?"].append(ev)
    for key, evs in failures.items():
        evs.sort(key=lambda e: e.timestamp)
        for i, anchor in enumerate(evs):
            window = [e for e in evs[i:] if e.timestamp - anchor.timestamp <= WINDOW]
            if len(window) >= THRESHOLD:
                succeeded = any(
                    e.event_type == "signin" and e.action == "success"
                    and e.user == window[0].user
                    and e.timestamp >= window[0].timestamp
                    for e in events
                )
                is_vpn_travel = all(
                    e.get("vpn") == "corporate-vpn" or e.get("location", "")
                    for e in window
                )
                unique_devices = len({e.get("device", "") for e in window})
                is_multi_device = unique_devices >= 2
                if is_vpn_travel and is_multi_device:
                    sev = Severity.HIGH if succeeded else Severity.MEDIUM
                    title = ("Brute force resulting in successful login"
                             if succeeded else "Probable brute-force / password spray")
                    suppressed.append({
                        "alert": Alert(
                            rule_id="SOC-AUTH-001", title=title, severity=sev,
                            events=window,
                            mitre_techniques=["T1110.003"] + (["T1078"] if succeeded else []),
                            description=(f"{len(window)} failed sign-ins for '{key}' "
                                         f"within {WINDOW}."),
                            confidence=0.85 if succeeded else 0.6,
                        ),
                        "suppressed": True,
                        "reason": (f"VPN travel pattern: {unique_devices} devices, "
                                   f"corporate VPN, geo data present. "
                                   f"Likely cached credentials on stale devices — not a real spray."),
                    })
                break

    # --- SOC-NET-005: Admin single-host service install ---
    by_user: dict[str, set[str]] = defaultdict(set)
    evidence: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.event_type in {"logon", "service_install", "smb"} and \
                e.get("logon_type") in {"3", "remote", "network"} or \
                e.event_type == "service_install":
            user = e.user or "?"
            if e.host:
                by_user[user].add(e.host)
            evidence[user].append(e)
    for user, hosts in by_user.items():
        if len(hosts) >= 2:
            is_admin = user.startswith("admin_") or (user and "admin" in user.lower())
            signed_tools = all(
                e.get("signature") or e.get("signed") or
                e.get("image", "").lower().startswith("c:\\windows\\")
                for e in evidence[user]
            )
            single_host = len(hosts) == 1
            if is_admin and signed_tools and single_host:
                suppressed.append({
                    "alert": Alert(
                        rule_id="SOC-NET-005",
                        title=f"Lateral movement: '{user}' active on {len(hosts)} hosts",
                        severity=Severity.HIGH,
                        events=evidence[user],
                        mitre_techniques=["T1021.002", "T1570"],
                        description=(f"Account '{user}' performed remote logons / service "
                                     f"installs across {sorted(hosts)}."),
                        confidence=0.65,
                    ),
                    "suppressed": True,
                    "reason": (f"Admin user on single host with signed/Windows tools. "
                               f"Routine maintenance — not lateral movement."),
                })

    # --- SOC-CONF-006: Signed PowerShell on admin host ---
    for ev in events:
        if ev.event_type not in {"process_create", "alert"}:
            continue
        proc = ev.get("process", "")
        if "powershell" not in proc.lower() or "-enc" not in proc.lower():
            continue
        is_signed = ev.get("verdict") == "signed" or ev.get("signature") == "Microsoft Windows"
        is_admin_host = ev.host and "EXEC" in ev.host
        if is_signed and is_admin_host:
            suppressed.append({
                "alert": Alert(
                    rule_id="SOC-CONF-006",
                    title=f"Suspicious PowerShell on {ev.host}",
                    severity=Severity.MEDIUM,
                    events=[ev],
                    mitre_techniques=["T1059.001"],
                    description=(f"Encoded PowerShell by '{ev.user}' on {ev.host}."),
                    confidence=0.7,
                ),
                "suppressed": True,
                "reason": (f"Signed binary ({ev.get('signature', 'Microsoft Windows')}) "
                           f"on admin host ({ev.host}). Routine IT administration."),
            })

    # --- SOC-CONF-007: Bulk internal email with clean auth ---
    for ev in events:
        if ev.event_type != "email":
            continue
        sender = ev.get("sender", "")
        recipients = ev.get("recipients_count", 0)
        verdict = ev.get("verdict", "")
        spf = ev.get("spf", "")
        dkim = ev.get("dkim", "")
        if recipients >= 50 and sender.endswith("@contoso.com"):
            if verdict == "clean" and spf == "pass" and dkim == "pass":
                suppressed.append({
                    "alert": Alert(
                        rule_id="SOC-CONF-007",
                        title=f"Bulk internal email ({recipients} recipients)",
                        severity=Severity.LOW,
                        events=[ev],
                        mitre_techniques=["T1566"],
                        description=(f"Email from '{sender}' to {recipients} recipients."),
                        confidence=0.35,
                    ),
                    "suppressed": True,
                    "reason": (f"Internal sender with clean SPF/DKIM/DMARC. "
                               f"Legitimate bulk communication — not phishing."),
                })

    return suppressed


# --- detections --------------------------------------------------------------
@rule
def detect_brute_force(events: list[Event]) -> list[Alert]:
    """T1110 — many failed sign-ins for an account, optionally followed by success.

    Threshold logic mirrors a Sentinel 'multiple failed logons' analytics rule:
    >= 5 failures from the same source within 10 minutes.
    """
    WINDOW = timedelta(minutes=10)
    THRESHOLD = 5
    alerts: list[Alert] = []

    failures: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        if ev.event_type == "signin" and ev.action == "failure":
            failures[ev.user or ev.src_ip or "?"].append(ev)

    for key, evs in failures.items():
        evs.sort(key=lambda e: e.timestamp)
        # sliding window count
        for i, anchor in enumerate(evs):
            window = [e for e in evs[i:] if e.timestamp - anchor.timestamp <= WINDOW]
            if len(window) >= THRESHOLD:
                # was there a SUCCESS for the same user shortly after?
                succeeded = any(
                    e.event_type == "signin" and e.action == "success"
                    and e.user == window[0].user
                    and e.timestamp >= window[0].timestamp
                    for e in events
                )
                sev = Severity.HIGH if succeeded else Severity.MEDIUM
                title = ("Brute force resulting in successful login"
                         if succeeded else "Probable brute-force / password spray")
                # FP heuristic: VPN/travel pattern — failures from same IP across
                # multiple devices with corporate VPN flag is likely cached creds
                # on stale devices, not a real spray.
                is_vpn_travel = all(
                    e.get("vpn") == "corporate-vpn" or
                    e.get("location", "")  # geo data present = likely travel
                    for e in window
                )
                unique_devices = len({e.get("device", "") for e in window})
                is_multi_device = unique_devices >= 2
                if is_vpn_travel and is_multi_device:
                    continue  # suppress — VPN travel with cached creds
                confidence = 0.4 if (is_vpn_travel or is_multi_device) else (0.85 if succeeded else 0.6)
                alerts.append(Alert(
                    rule_id="SOC-AUTH-001",
                    title=title,
                    severity=sev,
                    events=window + ([e for e in events
                                      if e.action == "success" and e.user == window[0].user]
                                     if succeeded else []),
                    mitre_techniques=["T1110.003"] + (["T1078"] if succeeded else []),
                    description=(f"{len(window)} failed sign-ins for "
                                 f"'{key}' within {WINDOW}."
                                 + (" A successful login followed — possible account "
                                    "compromise." if succeeded else "")),
                    confidence=confidence,
                ))
                break  # one alert per entity is enough for triage
    return alerts


@rule
def detect_phishing(events: list[Event]) -> list[Alert]:
    """T1566.002 — inbound email flagged malicious, plus a click on the link."""
    alerts: list[Alert] = []
    suspicious_mail = [
        e for e in events
        if e.event_type == "email"
        and e.get("verdict") in {"phish", "malicious", "suspicious"}
    ]
    for mail in suspicious_mail:
        recipient = mail.get("recipient") or mail.user
        clicked = [
            e for e in events
            if e.event_type in {"url_click", "proxy"}
            and e.get("user") == recipient
            and e.get("url", "").find(mail.get("url", "\0")) >= 0
        ]
        sev = Severity.HIGH if clicked else Severity.MEDIUM
        alerts.append(Alert(
            rule_id="SOC-MAIL-002",
            title=("Phishing link clicked by user" if clicked
                   else "Malicious email delivered"),
            severity=sev,
            events=[mail] + clicked,
            mitre_techniques=["T1566.002"],
            description=(f"Email from '{mail.get('sender')}' to '{recipient}' "
                         f"verdict={mail.get('verdict')}."
                         + (" User clicked the embedded link." if clicked
                            else " No click observed yet.")),
            confidence=0.9 if clicked else 0.55,
        ))
    return alerts


@rule
def detect_malware_c2(events: list[Event]) -> list[Alert]:
    """T1059/T1071 — EDR malware detection and/or repeated C2 beaconing."""
    alerts: list[Alert] = []

    # 1) Direct EDR detection
    edr_hits = [
        e for e in events
        if e.source.lower() in {"defender", "edr"}
        and e.event_type in {"alert", "malware", "process_create"}
        and e.get("verdict") in {"malicious", "blocked", "detected"}
    ]
    for hit in edr_hits:
        alerts.append(Alert(
            rule_id="SOC-EDR-003",
            title=f"EDR malware detection on {hit.host}",
            severity=Severity.HIGH,
            events=[hit],
            mitre_techniques=["T1059.001"],
            description=(f"Defender flagged '{hit.get('process')}' on "
                         f"{hit.host} as {hit.get('verdict')} "
                         f"({hit.get('threat', 'unknown threat')})."),
            confidence=0.9,
        ))

    # 2) Behavioural: repeated equal-interval connections to one external IP (beaconing)
    conns: dict[tuple, list[Event]] = defaultdict(list)
    for e in events:
        if e.event_type in {"netflow", "proxy"} and e.dst_ip:
            conns[(e.host, e.dst_ip)].append(e)
    for (host, dst), evs in conns.items():
        if len(evs) >= 5:
            evs.sort(key=lambda e: e.timestamp)
            gaps = [(evs[i + 1].timestamp - evs[i].timestamp).total_seconds()
                    for i in range(len(evs) - 1)]
            # low variance in gaps = machine-like beacon
            avg = sum(gaps) / len(gaps)
            if avg > 0 and all(abs(g - avg) <= max(2.0, avg * 0.15) for g in gaps):
                alerts.append(Alert(
                    rule_id="SOC-NET-004",
                    title=f"Possible C2 beaconing from {host}",
                    severity=Severity.HIGH,
                    events=evs,
                    mitre_techniques=["T1071.001"],
                    description=(f"{len(evs)} regular connections from {host} to "
                                 f"{dst} (~{avg:.0f}s interval) — consistent with "
                                 f"automated C2 beaconing."),
                    confidence=0.7,
                ))
    return alerts


@rule
def detect_lateral_movement(events: list[Event]) -> list[Alert]:
    """T1021.002 — admin-share / remote-service use across multiple hosts."""
    alerts: list[Alert] = []
    by_user: dict[str, set[str]] = defaultdict(set)
    evidence: dict[str, list[Event]] = defaultdict(list)

    for e in events:
        if e.event_type in {"logon", "service_install", "smb"} and \
                e.get("logon_type") in {"3", "remote", "network"} or \
                e.event_type == "service_install":
            user = e.user or "?"
            if e.host:
                by_user[user].add(e.host)
            evidence[user].append(e)

    for user, hosts in by_user.items():
        if len(hosts) >= 2:
            # FP heuristic: admin on a single host with signed tool is likely
            # routine maintenance, not lateral movement.
            is_admin = user.startswith("admin_") or (user and "admin" in user.lower())
            signed_tools = all(
                e.get("signature") or e.get("signed") or
                e.get("image", "").lower().startswith("c:\\windows\\")
                for e in evidence[user]
            )
            single_host = len(hosts) == 1
            if is_admin and signed_tools and single_host:
                continue  # suppress — routine admin work
            confidence = 0.45 if is_admin and signed_tools else 0.65
            alerts.append(Alert(
                rule_id="SOC-NET-005",
                title=f"Lateral movement: '{user}' active on {len(hosts)} hosts",
                severity=Severity.HIGH,
                events=evidence[user],
                mitre_techniques=["T1021.002", "T1570"],
                description=(f"Account '{user}' performed remote logons / service "
                             f"installs across {sorted(hosts)} in a short window — "
                             f"indicative of lateral movement with valid accounts."),
                confidence=confidence,
            ))
    return alerts


@rule
def detect_suspicious_powershell(events: list[Event]) -> list[Alert]:
    """SOC-CONF-006 — encoded PowerShell with low-confidence FP heuristic.

    Encoded PowerShell is a strong signal of execution (T1059.001) but is
    also common in admin automation. We emit a low-confidence alert that the
    triage engine will flag as likely FP unless corroborating signals exist.
    """
    alerts: list[Alert] = []
    for ev in events:
        if ev.event_type not in {"process_create", "alert"}:
            continue
        proc = ev.get("process", "")
        if "powershell" not in proc.lower() or "-enc" not in proc.lower():
            continue
        # FP heuristic: signed binary on admin host is routine IT work
        is_signed = ev.get("verdict") == "signed" or ev.get("signature") == "Microsoft Windows"
        is_admin_host = ev.host and "EXEC" in ev.host
        if is_signed and is_admin_host:
            continue  # suppress — known-good admin activity
        confidence = 0.3 if is_signed else 0.7
        alerts.append(Alert(
            rule_id="SOC-CONF-006",
            title=f"Suspicious PowerShell on {ev.host}",
            severity=Severity.MEDIUM,
            events=[ev],
            mitre_techniques=["T1059.001"],
            description=(f"Encoded PowerShell executed by '{ev.user}' on "
                         f"{ev.host}: {proc[:80]}..."),
            confidence=confidence,
        ))
    return alerts


@rule
def detect_bulk_email_internal(events: list[Event]) -> list[Alert]:
    """SOC-CONF-007 — mass email from internal sender (possible FP).

    Internal bulk email with attachments can resemble phishing mass delivery.
    We emit a low-confidence alert so triage can verify sender legitimacy.
    """
    alerts: list[Alert] = []
    for ev in events:
        if ev.event_type != "email":
            continue
        sender = ev.get("sender", "")
        recipients = ev.get("recipients_count", 0)
        verdict = ev.get("verdict", "")
        spf = ev.get("spf", "")
        dkim = ev.get("dkim", "")
        # Only flag if it looks mass-distributed from internal source
        if recipients >= 50 and sender.endswith("@contoso.com"):
            # FP heuristic: clean auth + known sender = routine
            if verdict == "clean" and spf == "pass" and dkim == "pass":
                continue  # suppress — legitimate bulk email
            alerts.append(Alert(
                rule_id="SOC-CONF-007",
                title=f"Bulk internal email ({recipients} recipients)",
                severity=Severity.LOW,
                events=[ev],
                mitre_techniques=["T1566"],
                description=(f"Email from '{sender}' to {recipients} recipients "
                             f"with subject '{ev.get('subject', 'n/a')}' — "
                             f"verdict={verdict}, SPF={spf}, DKIM={dkim}."),
                confidence=0.35,
            ))
    return alerts
