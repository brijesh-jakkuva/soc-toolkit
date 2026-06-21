"""Alert triage — the Tier 1 workflow.

When dozens of alerts land in the queue, Tier 1 must decide in minutes which
ones matter. This module implements the scoring model a real SOC uses:

    priority = severity x confidence x asset_criticality

It also flags likely false positives and deduplicates so the analyst isn't
chasing the same root cause twice.
"""
from __future__ import annotations

import re

from .models import Alert, Status


# Asset criticality — in production this comes from a CMDB / asset inventory.
# 1 = low (test workstation) ... 5 = critical (domain controller, prod DB).
# We keep a few explicit high-value assets, then fall back to naming-convention
# patterns so the demo scales without an enormous hardcoded table.
CRITICAL_ASSETS: dict[str, int] = {
    "DC01": 5,   # domain controller
    "DC02": 5,   # domain controller
    "SQL-PROD-01": 5,
    "FS01": 3,   # file server
    "FS02": 3,
}

# Ordered patterns: first match wins. Mirrors how asset tiers are often derived
# from hostname conventions when a full CMDB lookup isn't available.
_PATTERN_TIERS: list[tuple[re.Pattern, int]] = [
    (re.compile(r"^DC\d+", re.I), 5),
    (re.compile(r"PROD", re.I), 5),
    (re.compile(r"^WS-EXEC", re.I), 4),
    (re.compile(r"^FS\d+", re.I), 3),
    (re.compile(r"^WS-(IT|HR)", re.I), 3),
    (re.compile(r"^WS-", re.I), 2),
]

DEFAULT_CRITICALITY = 1


def asset_criticality(host: str | None) -> int:
    """Resolve a host's business-criticality tier (1-5)."""
    if not host:
        return DEFAULT_CRITICALITY
    if host in CRITICAL_ASSETS:
        return CRITICAL_ASSETS[host]
    for pattern, tier in _PATTERN_TIERS:
        if pattern.search(host):
            return tier
    return DEFAULT_CRITICALITY


def _alert_criticality(alert: Alert) -> int:
    """Highest criticality among hosts referenced by the alert."""
    tiers = [asset_criticality(ev.host) for ev in alert.events if ev.host]
    return max(tiers) if tiers else DEFAULT_CRITICALITY


def triage(alerts: list[Alert]) -> list[Alert]:
    """Score, dedupe, and sort alerts — the Tier 1 workflow.

    Returns the queue sorted highest-priority first, with each alert's
    `priority_score`, `asset_criticality`, and `status` set.
    """
    seen: set[str] = set()
    result: list[Alert] = []

    for alert in alerts:
        # dedup: same rule firing on the same entity is one item to work
        dedup_key = f"{alert.rule_id}:{alert.entity}"
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        # score: severity (0-4) x confidence (0-1) x asset criticality (1-5)
        alert.asset_criticality = _alert_criticality(alert)
        alert.priority_score = round(
            int(alert.severity) * alert.confidence * alert.asset_criticality, 2
        )

        # false-positive heuristic: low-confidence detections are auto-flagged
        # for review rather than escalated, reducing analyst fatigue.
        alert.status = (
            Status.FALSE_POSITIVE if alert.confidence < 0.4 else Status.TRIAGED
        )
        result.append(alert)

    result.sort(key=lambda a: a.priority_score, reverse=True)
    return result
