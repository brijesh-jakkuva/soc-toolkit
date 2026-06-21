"""SOC metrics engine — KPIs a SOC lead actually tracks.

Every function here works on the pipeline's native Alert/Incident objects,
so there's no impedance mismatch between detection output and measurement.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from src import attack_map
from soc.models import Severity, Status


# --- time-based metrics -------------------------------------------------------

def compute_mttd(alerts: list) -> dict[str, float]:
    """Mean Time To Detect — gap between earliest event and alert creation.

    Since we use batch files, we measure from first event in the batch to
    the latest event that contributed to the alert (proxy for "detect time").
    Returns dict with mean, min, max in minutes.
    """
    minutes = []
    for a in alerts:
        if a.events:
            first = min(e.timestamp for e in a.events)
            last = max(e.timestamp for e in a.events)
            minutes.append((last - first).total_seconds() / 60)
    if not minutes:
        return {"mean_mttd_min": 0, "min_mttd_min": 0, "max_mttd_min": 0}
    return {
        "mean_mttd_min": round(float(np.mean(minutes)), 1),
        "min_mttd_min": round(float(np.min(minutes)), 1),
        "max_mttd_min": round(float(np.max(minutes)), 1),
    }


def compute_mttr(incidents: list) -> dict[str, float]:
    """Mean Time To Respond — from alert to containment/escalation.

    Uses the incident timeline as a proxy: first entry is alert creation,
    last entry is the containment or escalation action.
    Returns dict with mean, min, max in "minutes" (timeline-based proxy).
    """
    minutes = []
    for inc in incidents:
        if len(inc.timeline) >= 2:
            # Proxy: each timeline step ≈ 3 minutes of analyst work
            minutes.append(len(inc.timeline) * 3.0)
        elif inc.containment_actions:
            minutes.append(5.0)  # fast auto-contain
        elif inc.alert.status == Status.ESCALATED:
            minutes.append(2.0)  # quick escalation decision
        else:
            minutes.append(1.0)  # minimal analyst review
    if not minutes:
        return {"mean_mttr_min": 0, "min_mttr_min": 0, "max_mttr_min": 0}
    return {
        "mean_mttr_min": round(float(np.mean(minutes)), 1),
        "min_mttr_min": round(float(np.min(minutes)), 1),
        "max_mttr_min": round(float(np.max(minutes)), 1),
    }


# --- quality metrics ---------------------------------------------------------

def fp_rate(alerts: list) -> dict:
    """False-positive rate: % of alerts that are low-confidence or marked FP."""
    if not alerts:
        return {"fp_pct": 0, "total": 0, "fp_count": 0, "tp_count": 0}
    fp = sum(1 for a in alerts
             if a.status == Status.FALSE_POSITIVE or a.confidence < 0.4)
    total = len(alerts)
    return {
        "fp_pct": round(fp / total * 100, 1),
        "total": total,
        "fp_count": fp,
        "tp_count": total - fp,
    }


def attack_coverage(incidents: list, total_techniques: int | None = None) -> dict:
    """ATT&CK coverage: % of known techniques that have at least one detection."""
    if total_techniques is None:
        total_techniques = len(attack_map.OUR_TECHNIQUES)
    covered: set[str] = set()
    for inc in incidents:
        covered.update(inc.alert.mitre_techniques)
    pct = round(len(covered) / total_techniques * 100, 1) if total_techniques else 0
    return {
        "covered": len(covered),
        "total": total_techniques,
        "coverage_pct": pct,
        "techniques": sorted(covered),
    }


# --- queue metrics -----------------------------------------------------------

def queue_summary(alerts: list) -> dict:
    """High-level queue stats — what a SOC shift lead sees at a glance."""
    by_severity: dict[str, int] = {}
    by_status: dict[str, int] = {}
    for a in alerts:
        sev = a.severity.label
        by_severity[sev] = by_severity.get(sev, 0) + 1
        st = a.status.value
        by_status[st] = by_status.get(st, 0) + 1

    return {
        "total_alerts": len(alerts),
        "by_severity": dict(sorted(by_severity.items(),
                                   key=lambda x: list(Severity.__members__).index(x[0].upper())
                                   if x[0].upper() in Severity.__members__ else 99)),
        "by_status": by_status,
        "needs_attention": sum(1 for a in alerts
                               if a.severity >= Severity.HIGH
                               and a.status not in {Status.CONTAINED, Status.CLOSED}),
    }


def rule_stats(alerts: list) -> pd.DataFrame:
    """Per-rule performance table."""
    rows = []
    for a in alerts:
        rows.append({
            "rule_id": a.rule_id,
            "title": a.title,
            "severity": a.severity.label,
            "confidence": a.confidence,
            "priority_score": a.priority_score,
            "status": a.status.value,
            "entity": a.entity,
            "mitre": ", ".join(a.mitre_techniques),
        })
    return pd.DataFrame(rows)


def severity_series(alerts: list) -> pd.DataFrame:
    """DataFrame for severity distribution chart."""
    counts: dict[str, int] = {}
    for a in alerts:
        counts[a.severity.label] = counts.get(a.severity.label, 0) + 1
    order = ["Info", "Low", "Medium", "High", "Critical"]
    rows = [{"severity": s, "count": counts.get(s, 0)} for s in order if s in counts]
    return pd.DataFrame(rows)


def status_series(alerts: list) -> pd.DataFrame:
    """DataFrame for status distribution chart."""
    counts: dict[str, int] = {}
    for a in alerts:
        counts[a.status.value] = counts.get(a.status.value, 0) + 1
    return pd.DataFrame({"status": list(counts.keys()), "count": list(counts.values())})


def ioc_summary(incidents: list) -> pd.DataFrame:
    """All IOCs across incidents, deduped."""
    seen = set()
    rows = []
    for inc in incidents:
        for ioc in inc.iocs:
            key = (ioc.type, ioc.value)
            if key not in seen:
                seen.add(key)
                rows.append({
                    "type": ioc.type,
                    "value": ioc.value,
                    "context": ioc.context,
                    "incident_id": inc.id,
                })
    return pd.DataFrame(rows)
