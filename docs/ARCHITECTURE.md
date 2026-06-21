# Architecture — how this maps to a real SOC / SIEM stack

This project is a deliberately small model of an enterprise detection-and-response
pipeline. Each module corresponds to a real capability you'd operate in a SOC.

```
  Log sources                 SIEM / XDR                       SOAR / Analyst
  ───────────                 ──────────                       ──────────────
  Entra ID sign-ins ─┐
  Defender for O365 ─┤   ┌──────────────┐   ┌────────────┐   ┌──────────────┐
  Defender for EP   ─┼─▶ │  Ingestion / │─▶ │  Analytics │─▶ │  Incident +  │
  Firewall / proxy  ─┤   │ normalisation│   │   rules    │   │  automation  │
  Windows Sec log   ─┘   │   (ASIM)     │   │ (KQL/Sigma)│   │ (playbooks)  │
                         └──────────────┘   └────────────┘   └──────────────┘
                              │                   │                  │
  this repo:              ingest.py          detection.py       triage.py
                                              +detections/      enrichment.py
                                                                containment.py
                                                                reporting.py
```

## Stage-by-stage mapping

| Real-world component | This project | Notes |
|----------------------|--------------|-------|
| Log shippers / connectors (AMA, Defender connectors) | `data/*.jsonl` as input | Pre-collected sample logs stand in for live connectors. |
| **Normalisation** (Sentinel **ASIM**, CIM in Splunk) | `ingest.py` → `Event` schema | One schema so detections are written once across sources. |
| **Analytics rules** (Sentinel scheduled rules, Splunk correlation searches) | `detection.py` + `detections/sentinel/*.kql` + `detections/sigma/*.yml` | Python is the runnable twin; KQL/Sigma are the deployable artifacts. |
| **Alert triage / queue** | `triage.py` + `reporting.render_queue` | Scoring = severity × confidence × asset criticality. |
| **Threat intel / enrichment** (MISP, VirusTotal, GeoIP, CMDB) | `enrichment.py` (mock TI) | IOC extraction + context; swap mock for real APIs. |
| **SOAR automation** (Logic Apps, Sentinel automation rules, XSOAR) | `containment.py` | Simulated, guardrailed auto-containment with audit trail. |
| **Case / incident management** (Sentinel incidents, ServiceNow SIR) | `Incident` + `reporting.to_dict` | JSON record ready for a ticketing API. |
| **MITRE coverage mapping** | `mitre.py` | Drives purple-team / detection-gap discussions. |

## Design decisions worth defending in interview

1. **Normalise first.** Detection logic shouldn't care whether a log came from
   Entra ID or a firewall. This is why SIEMs invest so heavily in parsers (ASIM/CIM).

2. **Registry pattern for detections.** Adding a rule is a single decorator
   (`@rule`). Mirrors how a SOC continuously onboards detections without touching
   the engine — and keeps rules independently testable.

3. **Risk-based triage, not severity-alone.** A *Medium* alert on a domain controller
   can outrank a *High* on a test box. Multiplying by asset criticality encodes the
   TRA output into runtime prioritisation.

4. **Guardrailed automation.** Auto-containment is allowed only for low-criticality,
   high-confidence cases; critical assets are escalated for change-controlled,
   human-authorised action. This is the difference between a helpful SOAR playbook
   and one that takes down production.

5. **Everything is documented + auditable.** Each incident carries a timeline,
   IOCs, actions, root cause, and recommendations — because in a real SOC the
   write-up *is* the deliverable (handover, audit, lessons learned).

## What I'd add for production
- Real connectors + streaming ingestion (Event Hub / Kafka) instead of batch files.
- Live threat-intel and UEBA/ML baselining for anomaly detection.
- De-dup/correlation across rules into a single incident (entity graph).
- Metrics: MTTD / MTTR, false-positive rate, detection coverage vs ATT&CK.
- Test data that includes benign noise to measure precision/recall of each rule.
