"""Data layer — wraps the SOC pipeline and generates benign noise.

Provides:
    run_all_scenarios()  → combined queue + incidents across all 4 attack files
    generate_benign_events() → synthetic normal traffic for FP measurement
"""
from __future__ import annotations

import sys
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np

# Add project root so `soc` package is importable.
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from soc import pipeline  # noqa: E402
from soc.models import Event  # noqa: E402

DATA_DIR = ROOT / "data"

SCENARIO_FILES = [
    "brute_force.jsonl",
    "phishing.jsonl",
    "malware.jsonl",
    "lateral_movement.jsonl",
    "fp_admin_powershell.jsonl",
    "fp_vpn_travel.jsonl",
    "fp_scheduled_task.jsonl",
    "fp_bulk_email.jsonl",
]


def run_all_scenarios() -> tuple[list, list]:
    """Run every scenario file through the pipeline.

    Returns (all_alerts, all_incidents) combined across all scenarios.
    """
    all_alerts: list = []
    all_incidents: list = []
    for fname in SCENARIO_FILES:
        path = DATA_DIR / fname
        if not path.exists():
            continue
        queue, incidents = pipeline.run_file(path)
        all_alerts.extend(queue)
        all_incidents.extend(incidents)
    return all_alerts, all_incidents


def run_scenario(name: str) -> tuple[list, list]:
    """Run a single scenario by name (without .jsonl suffix)."""
    path = DATA_DIR / f"{name}.jsonl"
    if not path.exists():
        return [], []
    return pipeline.run_file(path)


def generate_benign_events(n: int = 50, seed: int = 42) -> list[Event]:
    """Synthetic normal traffic — should NOT trigger detections.

    Models everyday activity: successful sign-ins, normal email delivery,
    routine process execution, regular SMB auth. Used to measure false-positive
    rate (precision) of the detection rules.
    """
    rng = np.random.RandomState(seed)
    base = datetime(2026, 6, 15, 9, 0, 0)
    events: list[Event] = []

    normal_users = [
        "abrown", "cmartin", "dlee", "egarcia", "fnguyen",
        "gpatel", "hsmith", "iwilson", "jkim", "lchen",
    ]
    normal_hosts = [
        "WS-SALES-001", "WS-SALES-002", "WS-HR-001", "WS-HR-002",
        "WS-IT-001", "WS-MKT-001", "WS-FIN-001", "WS-OPS-001",
    ]
    internal_ips = [f"10.0.1.{i}" for i in range(10, 30)]

    for i in range(n):
        ts = base + timedelta(minutes=int(rng.uniform(0, 480)))
        choice = rng.choice(["signin", "email", "process", "smb"], p=[0.4, 0.3, 0.15, 0.15])

        if choice == "signin":
            # Normal successful sign-in — single attempt, business hours
            u = f"{rng.choice(normal_users)}@contoso.com"
            ip = rng.choice(internal_ips)
            events.append(Event(
                timestamp=ts, source="AzureAD", event_type="signin",
                user=u, src_ip=ip, host=None, action="success",
                raw={"user": u, "src_ip": ip, "action": "success"},
            ))
        elif choice == "email":
            # Legitimate email — clean verdict
            u = f"{rng.choice(normal_users)}@contoso.com"
            events.append(Event(
                timestamp=ts, source="Defender for O365", event_type="email",
                user=u, src_ip=None, host=None, action="delivered",
                raw={"sender": "colleague@contoso.com", "recipient": u,
                     "verdict": "clean", "action": "delivered"},
            ))
        elif choice == "process":
            # Normal process — signed, known binary
            u = f"{rng.choice(normal_users)}@contoso.com"
            h = rng.choice(normal_hosts)
            events.append(Event(
                timestamp=ts, source="Defender for Endpoint",
                event_type="process_create", user=u, src_ip=None,
                host=h, action="created",
                raw={"process": "outlook.exe", "verdict": "clean", "host": h},
            ))
        else:
            # Normal SMB — same host, routine file access
            u = f"{rng.choice(normal_users)}@contoso.com"
            h = rng.choice(normal_hosts)
            ip = rng.choice(internal_ips)
            events.append(Event(
                timestamp=ts, source="Windows Security", event_type="logon",
                user=u, src_ip=ip, host=h, action="success",
                raw={"logon_type": "3", "user": u, "host": h, "src_ip": ip},
            ))

    events.sort(key=lambda e: e.timestamp)
    return events
