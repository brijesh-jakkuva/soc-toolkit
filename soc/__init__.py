"""SOC Toolkit: a Tier 1/2 Security Operations toolkit.

Modules:
    models       - core dataclasses (Event, Alert, Incident, IOC)
    ingest       - normalise heterogeneous logs into a common Event schema
    detection    - detection rules (Sigma/Sentinel-equivalent logic)
    triage       - severity scoring, prioritisation, false-positive flagging
    enrichment   - IOC extraction, asset & threat-intel context
    mitre        - MITRE ATT&CK technique catalogue and mapping
    containment  - Tier-2 response actions (simulated, auditable)
    reporting    - incident record + human-readable summary
    pipeline     - wires the stages together
"""

__version__ = "1.0.0"
