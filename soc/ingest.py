"""Log ingestion & normalisation.

The first job of a SIEM (and of Tier 1) is to take many vendor log formats and
normalise them into one schema so detections can be written once. Here we read
JSONL files and map known source formats onto the common `Event` model.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from .models import Event


def _parse_ts(value: str) -> datetime:
    """Parse ISO-8601 timestamps, tolerating a trailing 'Z'."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


# Each source format declares how its fields map onto the normalised Event.
# In a real SIEM this is the "parser"/"normaliser" layer (e.g. ASIM in Sentinel).
def _normalise(record: dict) -> Event:
    source = record.get("source", "unknown")
    return Event(
        timestamp=_parse_ts(record["timestamp"]),
        source=source,
        event_type=record.get("event_type", "generic"),
        user=record.get("user"),
        src_ip=record.get("src_ip"),
        dst_ip=record.get("dst_ip"),
        host=record.get("host"),
        action=record.get("action"),
        raw=record,
    )


def load_events(path: str | Path) -> list[Event]:
    """Load and normalise a JSONL log file into a time-sorted list of Events."""
    path = Path(path)
    events: list[Event] = []
    with path.open(encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, start=1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                # A robust ingest pipeline logs and skips malformed lines
                # rather than dropping the whole batch.
                print(f"[ingest] skipped malformed line {line_no} in {path.name}: {exc}")
                continue
            events.append(_normalise(record))
    events.sort(key=lambda e: e.timestamp)
    return events
