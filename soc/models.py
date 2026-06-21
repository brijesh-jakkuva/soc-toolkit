"""Core data structures shared across the SOC pipeline.

These mirror the entities a real SIEM/SOAR works with: a normalised *Event*,
a detection *Alert*, an *IOC*, and the *Incident* that an analyst opens and
documents in the incident-management system.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum, Enum
from typing import Any


class Severity(IntEnum):
    """Alert/incident severity. Ordered so we can sort the queue by it."""
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.title()


class Status(str, Enum):
    """Lifecycle of an alert/incident inside the SOC."""
    NEW = "New"
    TRIAGED = "Triaged"
    FALSE_POSITIVE = "False Positive"
    ESCALATED = "Escalated"
    CONTAINED = "Contained"
    CLOSED = "Closed"


@dataclass
class Event:
    """A single normalised log line from any source (auth, email, EDR, network).

    Normalisation is the first thing a SIEM does: collapse many vendor formats
    into one schema so detection logic is written once.
    """
    timestamp: datetime
    source: str                      # e.g. "AzureAD", "Defender", "Firewall"
    event_type: str                  # e.g. "signin", "process_create"
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    host: str | None = None
    action: str | None = None        # e.g. "success", "failure", "blocked"
    raw: dict[str, Any] = field(default_factory=dict)

    def get(self, key: str, default: Any = None) -> Any:
        """Look up a field on the event or inside its raw payload."""
        if hasattr(self, key) and getattr(self, key) is not None:
            return getattr(self, key)
        return self.raw.get(key, default)


@dataclass
class IOC:
    """An Indicator of Compromise extracted during investigation."""
    type: str                        # ip | domain | hash | email | url | account
    value: str
    context: str = ""                # why it matters

    def __hash__(self) -> int:
        return hash((self.type, self.value))


@dataclass
class Alert:
    """A detection rule fired against one or more events."""
    rule_id: str
    title: str
    severity: Severity
    events: list[Event] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    description: str = ""
    # scored during triage
    confidence: float = 0.5          # 0..1, likelihood it's a true positive
    asset_criticality: int = 1       # 1..5 business value of the affected asset
    priority_score: float = 0.0      # computed in triage
    status: Status = Status.NEW
    id: str = field(default_factory=lambda: f"ALERT-{uuid.uuid4().hex[:8]}")

    @property
    def entity(self) -> str:
        """Best-guess primary entity (user or host) for display."""
        for ev in self.events:
            if ev.user:
                return ev.user
        for ev in self.events:
            if ev.host:
                return ev.host
        return "unknown"


@dataclass
class Incident:
    """A validated, escalated case — the unit Tier 2 works and documents."""
    alert: Alert
    iocs: list[IOC] = field(default_factory=list)
    timeline: list[str] = field(default_factory=list)
    containment_actions: list[str] = field(default_factory=list)
    root_cause: str = ""
    recommendations: list[str] = field(default_factory=list)
    tier: int = 1
    id: str = field(default_factory=lambda: f"INC-{uuid.uuid4().hex[:8]}")

    def add_timeline(self, note: str) -> None:
        self.timeline.append(note)
