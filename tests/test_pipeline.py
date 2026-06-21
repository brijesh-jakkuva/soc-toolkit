"""Tests for the SOC Toolkit pipeline.

Run: python3 -m pytest tests/ -q   (from the soc_project directory)
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from soc import detection, enrichment, pipeline, triage  # noqa: E402
from soc.ingest import load_events  # noqa: E402
from soc.models import Severity, Status  # noqa: E402

DATA = ROOT / "data"


# --- ingest ------------------------------------------------------------------
def test_ingest_normalises_and_sorts():
    events = load_events(DATA / "brute_force.jsonl")
    assert events, "should load events"
    # comments and blank lines are skipped
    assert all(e.event_type for e in events)
    # sorted ascending by timestamp
    ts = [e.timestamp for e in events]
    assert ts == sorted(ts)


# --- detection ---------------------------------------------------------------
def test_brute_force_detects_success_as_high():
    events = load_events(DATA / "brute_force.jsonl")
    alerts = detection.detect_brute_force(events)
    assert len(alerts) == 1
    a = alerts[0]
    assert a.rule_id == "SOC-AUTH-001"
    assert a.severity == Severity.HIGH          # success followed -> High
    assert "T1110.003" in a.mitre_techniques
    assert "T1078" in a.mitre_techniques        # valid-accounts technique added


def test_single_failure_is_not_an_alert():
    # the CEO mistyped once; must not generate a brute-force alert
    events = load_events(DATA / "brute_force.jsonl")
    alerts = detection.detect_brute_force(events)
    entities = {a.entity for a in alerts}
    assert "ceo@contoso.com" not in entities


def test_phishing_requires_click_for_high():
    events = load_events(DATA / "phishing.jsonl")
    alerts = detection.detect_phishing(events)
    clicked = [a for a in alerts if a.severity == Severity.HIGH]
    assert clicked, "clicked phishing should be High"
    assert clicked[0].entity == "ceo@contoso.com"


def test_beacon_detected_by_regular_interval():
    events = load_events(DATA / "malware.jsonl")
    alerts = detection.detect_malware_c2(events)
    rule_ids = {a.rule_id for a in alerts}
    assert "SOC-EDR-003" in rule_ids            # direct EDR detection
    assert "SOC-NET-004" in rule_ids            # beaconing behaviour


def test_lateral_movement_needs_multiple_hosts():
    events = load_events(DATA / "lateral_movement.jsonl")
    alerts = detection.detect_lateral_movement(events)
    assert len(alerts) == 1
    assert "svc_backup@contoso.com" in alerts[0].title
    # the normal interactive logon (abrown) must not trigger it
    assert "abrown" not in alerts[0].title


# --- triage ------------------------------------------------------------------
def test_triage_scores_and_sorts():
    events = load_events(DATA / "malware.jsonl")
    alerts = triage.triage(detection.run_all(events))
    scores = [a.priority_score for a in alerts]
    assert scores == sorted(scores, reverse=True)
    assert all(a.status in {Status.TRIAGED, Status.FALSE_POSITIVE} for a in alerts)


def test_asset_criticality_patterns():
    assert triage.asset_criticality("DC01") == 5
    assert triage.asset_criticality("WS-EXEC-007") == 4
    assert triage.asset_criticality("WS-SALES-014") == 2
    assert triage.asset_criticality(None) == 1
    assert triage.asset_criticality("UNKNOWN-BOX") == 1


def test_triage_dedup():
    events = load_events(DATA / "lateral_movement.jsonl")
    raw = detection.run_all(events) * 2          # duplicate the alerts
    deduped = triage.triage(raw)
    keys = {f"{a.rule_id}:{a.entity}" for a in deduped}
    assert len(keys) == len(deduped)             # no dup key survives


# --- enrichment --------------------------------------------------------------
def test_ioc_extraction_skips_internal_ips():
    events = load_events(DATA / "malware.jsonl")
    alert = next(a for a in detection.run_all(events) if a.rule_id == "SOC-NET-004")
    iocs = enrichment.extract_iocs(alert)
    ips = {i.value for i in iocs if i.type == "ip"}
    assert "45.137.21.9" in ips                  # external C2 captured
    assert not any(ip.startswith("10.") for ip in ips)   # internal excluded


def test_threat_intel_substring_match():
    events = load_events(DATA / "phishing.jsonl")
    alert = next(a for a in detection.run_all(events) if a.rule_id == "SOC-MAIL-002")
    iocs = enrichment.extract_iocs(alert)
    url = next(i for i in iocs if i.type == "url")
    assert "known-bad" in url.context           # URL inherits domain intel


# --- containment guardrail ---------------------------------------------------
def test_critical_asset_is_escalated_not_contained():
    _, incidents = pipeline.run_file(DATA / "lateral_movement.jsonl")
    inc = incidents[0]
    assert inc.alert.asset_criticality == 5      # DC01 in scope
    assert inc.alert.status == Status.ESCALATED
    assert inc.containment_actions == []         # nothing auto-executed


def test_low_criticality_is_auto_contained():
    _, incidents = pipeline.run_file(DATA / "brute_force.jsonl")
    inc = incidents[0]
    assert inc.alert.status == Status.CONTAINED
    assert inc.containment_actions, "should have executed containment"


# --- end to end --------------------------------------------------------------
@pytest.mark.parametrize("scenario", ["brute_force", "phishing", "malware",
                                       "lateral_movement"])
def test_pipeline_runs_every_scenario(scenario):
    queue, incidents = pipeline.run_file(DATA / f"{scenario}.jsonl")
    assert queue and incidents
    for inc in incidents:
        assert inc.root_cause
        assert inc.recommendations
        assert inc.timeline
