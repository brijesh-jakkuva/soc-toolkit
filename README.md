# SOC Toolkit — Detection & Response Platform

A complete SOC workflow in Python. Ingests logs, detects threats mapped to MITRE ATT&CK, triages by risk, auto-contains low-impact incidents, and generates plain-English executive summaries.

Built as a portfolio project for SOC Tier 1/2 analyst roles. Zero external dependencies — stdlib only (Python 3.10+).

---

## What it does

```
            ┌─────────────┐   ┌──────────┐   ┌─────────┐   ┌────────────┐   ┌────────────┐
 raw logs → │  ingest /   │ → │ detection│ → │ triage  │ → │ enrichment │ → │ containment│
 (JSONL)    │ normalise   │   │  engine  │   │ + score │   │ + MITRE +  │   │  + incident│
            └─────────────┘   └──────────┘   └─────────┘   │   IOCs     │   │   report   │
                                                            └────────────┘   └────────────┘
```

1. **Ingest & normalise** heterogeneous logs (auth, email, EDR, network) into one event schema
2. **Detect** with rule logic mapped to MITRE ATT&CK techniques
3. **Triage**: score each alert by severity × confidence × asset criticality, dedupe, flag FPs
4. **Enrich**: extract IOCs, map to MITRE, attach threat-intel context
5. **Contain**: guardrailed auto-containment (auto-isolate workstations, escalate critical assets)
6. **Report**: structured incident record + human-readable executive summary

## Quick start

```bash
cd soc_project
pip install -r requirements.txt
streamlit run src/app.py
```

Open **http://localhost:8501** — dark terminal-themed dashboard with 8 tabs.

## Dashboard tabs

| Tab | What it shows |
|-----|---------------|
| **Live Queue** | Risk-priority sorted alert queue, severity/status charts |
| **ATT&CK Coverage** | MITRE heat map, technique table, gap analysis with recommendations |
| **Incident Detail** | Full timeline, IOCs, containment actions, root cause |
| **SOC Metrics** | MTTD, MTTR, FP rate, ATT&CK coverage %, rule performance |
| **Run & Inspect** | Execute any scenario end-to-end, see alerts inline |
| **Executive Summary** | Plain-English narrative for non-technical stakeholders |
| **FP Test Lab** | How false-positive heuristics suppress benign-but-suspicious events |
| **Detection Failures** | Attacks that evade current rules and how to fix them |

## Scenarios included

### Real incidents (4)

| Scenario | Attack | MITRE |
|----------|--------|-------|
| `brute_force` | Password spray → successful login | T1110.003, T1078 |
| `phishing` | Malicious email + link clicked | T1566.002 |
| `malware` | EDR detection + C2 beaconing | T1059.001, T1071.001 |
| `lateral_movement` | Remote logons + service installs across hosts | T1021.002, T1570 |

### False positives (4)

| Scenario | Benign activity | Why it looks suspicious |
|----------|----------------|------------------------|
| `fp_admin_powershell` | IT admin runs signed PS for patching | Encoded command-line |
| `fp_vpn_travel` | CEO travels, stale devices fail auth | Multiple failures from unusual geo |
| `fp_scheduled_task` | IT creates backup scheduled task | Service install, admin account |
| `fp_bulk_email` | HR sends handbook to all staff | Mass email with attachment |

### Detection failures (3)

| Scenario | Attack that evades | Why missed |
|----------|-------------------|------------|
| `fail_slow_brute_force` | 3 attempts per account (below threshold) | Threshold is 5; no cross-account correlation |
| `fail_slow_beacon` | C2 with 40% jitter | Beacon detection requires < 15% jitter |
| `fail_encrypted_c2` | C2 tunneled through Azure CDN | Known-good destination IP; no beaconing pattern |

## Detection rules

| Rule ID | Name | MITRE | FP Heuristic |
|---------|------|-------|--------------|
| SOC-AUTH-001 | Brute force / password spray | T1110.003 | VPN + multi-device = cached creds |
| SOC-MAIL-002 | Phishing email + click | T1566.002 | — |
| SOC-EDR-003 | EDR malware detection | T1059.001 | — |
| SOC-NET-004 | C2 beaconing (regular intervals) | T1071.001 | — |
| SOC-NET-005 | Lateral movement (multi-host) | T1021.002 | Admin + signed tool + single host = routine |
| SOC-CONF-006 | Suspicious PowerShell | T1059.001 | Signed binary + admin host = routine |
| SOC-CONF-007 | Bulk internal email | T1566 | Clean SPF/DKIM + internal sender = routine |

## Architecture

```
soc_project/
├── src/
│   ├── app.py                  # Streamlit dashboard (8 tabs)
│   ├── data.py                 # Pipeline wrapper + benign event generator
│   ├── metrics.py              # MTTD, MTTR, FP rate, ATT&CK coverage
│   ├── attack_map.py           # MITRE matrix + gap recommendations
│   ├── executive_report.py     # Plain-English narrative generator
│   ├── detection_failures.py   # Attack evasion analysis
│   └── ...
├── soc/
│   ├── detection.py            # Rule engine with FP heuristics
│   ├── triage.py               # Risk-based scoring + dedup
│   ├── enrichment.py           # IOC extraction + threat intel
│   ├── containment.py          # Guardrailed auto-containment
│   ├── reporting.py            # Incident record + render
│   ├── models.py               # Event, Alert, Incident, IOC
│   ├── ingest.py               # JSONL normaliser
│   ├── pipeline.py             # Stage wiring
│   └── mitre.py                # ATT&CK technique catalogue
├── data/                       # 11 scenario JSONL files
├── detections/
│   ├── sigma/                  # Vendor-neutral detection rules
│   └── sentinel/               # Azure Sentinel KQL + analytics templates
├── playbooks/                  # NIST 800-61 incident response runbooks
├── docs/
│   ├── ARCHITECTURE.md         # How this maps to a real SOC stack
│   ├── FRAMEWORKS.md           # NIST CSF, ISO 27001, CIS, MITRE mapping
│   └── INTERVIEW_GUIDE.md      # JD crosswalk + likely Q&A
├── tests/
│   ├── test_pipeline.py        # 17 pipeline tests
│   └── test_metrics.py         # 36 metrics + FP + failure tests
├── requirements.txt            # streamlit, pandas, plotly, numpy
├── Dockerfile
└── docker-compose.yml
```

## Key design decisions

1. **Normalise first.** Detection logic doesn't care whether a log came from Entra ID or a firewall. One `Event` schema across all sources.

2. **Registry pattern for detections.** Adding a rule is one `@rule` decorator. Mirrors how a SOC continuously onboards detections without touching the engine.

3. **Risk-based triage, not severity-alone.** A Medium alert on a domain controller can outrank a High on a test box. Score = severity × confidence × asset criticality.

4. **Guardrailed automation.** Auto-containment only for low-criticality, high-confidence cases. Critical assets (DCs, prod DBs) are escalated for human authorisation.

5. **FP heuristics are first-class.** Every detection rule documents its false-positive conditions. The FP Test Lab tab shows exactly what gets suppressed and why.

6. **Detection failure analysis.** The system doesn't just detect — it shows what it misses and how to improve. This is how real SOC teams evolve.

## Test suite

```bash
python3 -m pytest tests/ -q
# 53 passed
```

## Deploy

```bash
docker build -t soc-toolkit .
docker-compose up
# → localhost:8501
```

## Tech stack

- **Python 3.10+** — stdlib only for the pipeline
- **Streamlit** — dashboard UI
- **Plotly** — charts
- **Pandas + NumPy** — data processing
- **pytest** — testing
- **Docker** — container deployment
