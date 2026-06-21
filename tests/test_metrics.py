"""Tests for the metrics engine and data layer."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import data, metrics, attack_map  # noqa: E402
from soc.models import Alert, Severity, Status, Event, Incident  # noqa: E402
from datetime import datetime, timedelta  # noqa: E402


# --- data layer --------------------------------------------------------------

def test_run_all_scenarios_returns_results():
    alerts, incidents = data.run_all_scenarios()
    assert alerts, "should produce alerts from at least one scenario"
    assert incidents, "should produce incidents from at least one scenario"


def test_run_scenario_single():
    queue, incidents = data.run_scenario("brute_force")
    assert len(queue) >= 1
    assert len(incidents) >= 1


def test_run_scenario_missing_file():
    queue, incidents = data.run_scenario("nonexistent")
    assert queue == [] and incidents == []


def test_benign_events_count():
    events = data.generate_benign_events(n=30)
    assert len(events) == 30


def test_benign_events_reproducible():
    e1 = data.generate_benign_events(seed=99)
    e2 = data.generate_benign_events(seed=99)
    assert [e.timestamp for e in e1] == [e.timestamp for e in e2]


def test_benign_events_sorted():
    events = data.generate_benign_events()
    ts = [e.timestamp for e in events]
    assert ts == sorted(ts)


def test_benign_no_malicious_ioc_types():
    """Benign events should not contain known-bad IPs or domains."""
    events = data.generate_benign_events()
    for ev in events:
        blob = str(ev.raw)
        assert "185.220.101.45" not in blob
        assert "malicious-login.com" not in blob
        assert "evil-c2.net" not in blob


# --- metrics: MTTD / MTTR ---------------------------------------------------

def _make_alert(event_count=3, severity=Severity.HIGH, confidence=0.8,
                status=Status.TRIAGED, entity="test@contoso.com",
                spread_minutes=0):
    base = datetime(2026, 6, 15, 10, 0, 0)
    events = [
        Event(timestamp=base + timedelta(minutes=i * spread_minutes),
              source="test", event_type="signin",
              user=entity, action="failure", raw={})
        for i in range(event_count)
    ]
    return Alert(
        rule_id="TEST-001", title="Test alert", severity=severity,
        events=events, confidence=confidence, status=status,
        priority_score=5.0,
        asset_criticality=2,
    )


def test_mttd_with_events():
    # Events spread over 20 min → MTTD should be 20 min
    alerts = [_make_alert(event_count=5, spread_minutes=5)]
    result = metrics.compute_mttd(alerts)
    assert result["mean_mttd_min"] == 20.0
    assert result["min_mttd_min"] == 20.0
    assert result["max_mttd_min"] == 20.0


def test_mttd_zero_delta():
    # All same timestamp → MTTD = 0
    alerts = [_make_alert(event_count=3, spread_minutes=0)]
    result = metrics.compute_mttd(alerts)
    assert result["mean_mttd_min"] == 0.0


def test_mttd_empty():
    result = metrics.compute_mttd([])
    assert result["mean_mttd_min"] == 0


def test_mttr_with_incidents():
    alert = _make_alert()
    inc = Incident(alert=alert)
    inc.add_timeline("Alert raised")
    inc.add_timeline("Investigation started")
    inc.add_timeline("Containment executed")
    result = metrics.compute_mttr([inc])
    assert result["mean_mttr_min"] > 0


def test_mttr_empty():
    result = metrics.compute_mttr([])
    assert result["mean_mttr_min"] == 0


# --- metrics: FP rate --------------------------------------------------------

def test_fp_rate_all_good():
    alerts = [_make_alert(confidence=0.9, status=Status.TRIAGED) for _ in range(5)]
    result = metrics.fp_rate(alerts)
    assert result["fp_pct"] == 0.0
    assert result["tp_count"] == 5


def test_fp_rate_all_fp():
    alerts = [_make_alert(confidence=0.2, status=Status.FALSE_POSITIVE) for _ in range(4)]
    result = metrics.fp_rate(alerts)
    assert result["fp_pct"] == 100.0


def test_fp_rate_empty():
    result = metrics.fp_rate([])
    assert result["fp_pct"] == 0


# --- metrics: attack coverage ------------------------------------------------

def test_attack_coverage_full():
    alert = _make_alert()
    alert.mitre_techniques = ["T1110.003", "T1566.002", "T1059.001"]
    inc = Incident(alert=alert)
    result = metrics.attack_coverage([inc], total_techniques=10)
    assert result["covered"] == 3
    assert result["coverage_pct"] == 30.0


def test_attack_coverage_empty():
    result = metrics.attack_coverage([], total_techniques=13)
    assert result["covered"] == 0
    assert result["coverage_pct"] == 0.0


# --- metrics: queue summary --------------------------------------------------

def test_queue_summary_counts():
    alerts = [
        _make_alert(severity=Severity.HIGH, status=Status.TRIAGED),
        _make_alert(severity=Severity.MEDIUM, status=Status.CONTAINED),
        _make_alert(severity=Severity.HIGH, status=Status.CONTAINED),
    ]
    summary = metrics.queue_summary(alerts)
    assert summary["total_alerts"] == 3
    assert summary["by_severity"]["High"] == 2
    assert summary["by_severity"]["Medium"] == 1
    # Only the HIGH + TRIAGED one needs attention
    assert summary["needs_attention"] == 1


# --- metrics: DataFrames -----------------------------------------------------

def test_severity_series():
    alerts = [_make_alert(severity=Severity.HIGH) for _ in range(3)]
    df = metrics.severity_series(alerts)
    assert not df.empty
    row = df[df["severity"] == "High"]
    assert row["count"].values[0] == 3


def test_status_series():
    alerts = [_make_alert(status=Status.CONTAINED),
              _make_alert(status=Status.TRIAGED)]
    df = metrics.status_series(alerts)
    assert len(df) == 2


def test_ioc_summary():
    alert = _make_alert()
    inc = Incident(alert=alert)
    from soc.models import IOC
    inc.iocs = [IOC(type="ip", value="1.2.3.4", context="test"),
                IOC(type="domain", value="evil.com", context="test")]
    df = metrics.ioc_summary([inc])
    assert len(df) == 2


# --- attack map --------------------------------------------------------------

def test_coverage_matrix_not_empty():
    matrix = attack_map.coverage_matrix()
    assert not matrix.empty
    # At least one technique detected
    assert matrix.values.sum() > 0


def test_all_technique_ids():
    ids = attack_map.all_technique_ids()
    assert len(ids) == len(attack_map.OUR_TECHNIQUES)
    assert "T1110.003" in ids


def test_technique_table():
    df = attack_map.technique_table()
    assert len(df) == len(attack_map.OUR_TECHNIQUES)
    assert set(df.columns) == {"tactic", "technique_id", "technique_name"}


# --- fp_rate double-count edge case -------------------------------------------

def test_fp_double_count_not_inflated():
    """An alert that is both FALSE_POSITIVE and low-confidence counts once."""
    from datetime import datetime as dt
    base = dt(2026, 6, 15, 10, 0, 0)
    ev = Event(timestamp=base, source="test", event_type="signin",
              user="x@y.com", action="failure", raw={})
    # Same alert added twice – once as FP, once as low-conf
    fp_alert = Alert(rule_id="T", title="t", severity=Severity.HIGH,
                     events=[ev], confidence=0.9,
                     status=Status.FALSE_POSITIVE, priority_score=1.0,
                     asset_criticality=1)
    lc_alert = Alert(rule_id="T", title="t", severity=Severity.HIGH,
                     events=[ev], confidence=0.2,
                     status=Status.TRIAGED, priority_score=1.0,
                     asset_criticality=1)
    result = metrics.fp_rate([fp_alert, lc_alert])
    # Each is FP for one reason → 2 FP out of 2
    assert result["fp_count"] == 2
    assert result["fp_pct"] == 100.0
    assert result["tp_count"] == 0


def test_fp_same_alert_both_conditions_counts_once():
    """One alert with status=FP AND confidence<0.4 → counted once."""
    from datetime import datetime as dt
    base = dt(2026, 6, 15, 10, 0, 0)
    ev = Event(timestamp=base, source="test", event_type="signin",
              user="x@y.com", action="failure", raw={})
    both = Alert(rule_id="T", title="t", severity=Severity.HIGH,
                 events=[ev], confidence=0.2,
                 status=Status.FALSE_POSITIVE, priority_score=1.0,
                 asset_criticality=1)
    result = metrics.fp_rate([both])
    assert result["fp_count"] == 1
    assert result["fp_pct"] == 100.0


# --- ioc_summary dedup -------------------------------------------------------

def test_ioc_summary_dedup():
    """Same IOC in two incidents → one row."""
    from soc.models import IOC
    alert1 = _make_alert(entity="a@b.com")
    alert2 = _make_alert(entity="a@b.com")
    inc1 = Incident(alert=alert1)
    inc2 = Incident(alert=alert2)
    ioc = IOC(type="ip", value="1.2.3.4", context="test")
    inc1.iocs = [ioc]
    inc2.iocs = [ioc]
    df = metrics.ioc_summary([inc1, inc2])
    assert len(df) == 1


# --- empty mitre techniques --------------------------------------------------

def test_rule_stats_empty_mitre():
    """Alert with no mitre techniques → empty string in mitre column."""
    from datetime import datetime as dt
    base = dt(2026, 6, 15, 10, 0, 0)
    ev = Event(timestamp=base, source="test", event_type="signin",
              user="x@y.com", action="failure", raw={})
    alert = Alert(rule_id="T", title="t", severity=Severity.HIGH,
                  events=[ev], mitre_techniques=[],
                  confidence=0.5, status=Status.TRIAGED,
                  priority_score=1.0, asset_criticality=1)
    df = metrics.rule_stats([alert])
    assert df["mitre"].iloc[0] == ""


# --- FP scenario integration tests -------------------------------------------

def test_fp_admin_powershell_low_confidence():
    """Admin PowerShell on admin host should produce low-confidence or no alert."""
    queue, _ = data.run_scenario("fp_admin_powershell")
    # Should either produce no alerts (suppressed) or low-confidence ones
    for a in queue:
        assert a.confidence < 0.5, f"Expected low confidence, got {a.confidence}"


def test_fp_vpn_travel_low_confidence():
    """VPN travel should produce low-confidence brute-force alert."""
    queue, _ = data.run_scenario("fp_vpn_travel")
    for a in queue:
        if a.rule_id == "SOC-AUTH-001":
            assert a.confidence < 0.5, f"Expected low confidence, got {a.confidence}"


def test_fp_bulk_email_low_confidence():
    """Bulk internal email with clean auth should produce low-confidence or no alert."""
    queue, _ = data.run_scenario("fp_bulk_email")
    for a in queue:
        assert a.confidence < 0.5, f"Expected low confidence, got {a.confidence}"


def test_fp_scheduled_task_suppressed():
    """Admin service install on single host should be suppressed by FP heuristic."""
    queue, _ = data.run_scenario("fp_scheduled_task")
    # Should be suppressed (no lateral movement alert) because single host + admin
    lm_alerts = [a for a in queue if a.rule_id == "SOC-NET-005"]
    for a in lm_alerts:
        assert a.confidence < 0.5


# --- executive report ---------------------------------------------------------

def test_executive_report_brute_force():
    """Executive summary for brute force incident has all sections."""
    from src import executive_report
    queue, incidents = data.run_scenario("brute_force")
    inc = incidents[0]
    summary = executive_report.generate_summary(inc)
    assert summary.what_happened
    assert len(summary.what_we_found) > 0
    assert len(summary.what_we_did) > 0
    assert summary.current_status
    assert summary.emoji in {"🟢", "🟡", "🔵", "⚪"}
    rendered = summary.render()
    assert "What happened" in rendered
    assert "What we found" in rendered
    assert "What we did" in rendered


def test_executive_report_phishing():
    from src import executive_report
    _, incidents = data.run_scenario("phishing")
    summary = executive_report.generate_summary(incidents[0])
    assert "deceptive email" in summary.what_happened.lower() or "phish" in summary.what_happened.lower()


def test_executive_report_fp_powershell():
    """FP scenario should produce a false-positive narrative."""
    from src import executive_report
    _, incidents = data.run_scenario("fp_admin_powershell")
    if incidents:
        summary = executive_report.generate_summary(incidents[0])
        assert "false positive" in summary.current_status.lower() or "False positive" in summary.current_status


def test_executive_report_all_scenarios():
    """Every scenario (real + FP) should produce a valid executive summary."""
    from src import executive_report
    for name in ["brute_force", "phishing", "malware", "lateral_movement",
                 "fp_admin_powershell", "fp_vpn_travel",
                 "fp_scheduled_task", "fp_bulk_email"]:
        _, incidents = data.run_scenario(name)
        for inc in incidents:
            summary = executive_report.generate_summary(inc)
            assert summary.incident_id
            assert summary.title
            assert summary.what_happened
            assert summary.emoji
