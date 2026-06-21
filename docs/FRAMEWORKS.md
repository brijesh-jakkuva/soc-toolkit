# Security Frameworks & Standards — how this project maps

The JD asks for working knowledge of NIST, ISO 27001/27002, CIS, COBIT, SABSA,
risk management, and TRA. This doc shows where each appears in the project and
gives you crisp talking points.

---

## NIST — two frameworks, know the difference
| Framework | What it is | Where it shows up here |
|-----------|-----------|------------------------|
| **NIST CSF 2.0** | Govern, Identify, Protect, **Detect, Respond, Recover** | The whole pipeline lives in *Detect → Respond → Recover*. Detection rules = Detect; containment/eradication = Respond; recovery steps in playbooks = Recover. |
| **NIST SP 800-61r2** | Computer Security Incident Handling Guide | Every playbook is structured on its lifecycle: *Preparation → Detection & Analysis → Containment, Eradication & Recovery → Post-Incident Activity*. |

**Talking point:** "I structure incidents on 800-61 and report coverage against the
CSF functions so leadership sees where we're strong (Detect) vs. thin (Recover)."

## MITRE ATT&CK
- Every alert is mapped to a technique (`soc/mitre.py`, Sigma `tags`, Sentinel `techniques`).
- Enables **detection-coverage** analysis and structures **purple-team** exercises:
  red emulates a technique, blue confirms the detection fires, gaps become new rules.

## ISO/IEC 27001 & 27002
- **27001** = the ISMS (management system, risk-based, Annex A controls, certifiable).
- **27002** = implementation guidance for those controls.
- Relevant Annex A controls demonstrated:
  - **A.8.15 Logging**, **A.8.16 Monitoring activities** → ingest + detection.
  - **A.5.24–A.5.28 Incident management** → playbooks + incident records.
  - **A.8.7 Protection against malware**, **A.8.23 Web filtering** → malware/phishing scenarios.

## CIS Controls v8 (prioritised, practical)
- **Control 8** Audit Log Management → `ingest.py` normalisation.
- **Control 10** Malware Defenses → EDR scenario.
- **Control 13** Network Monitoring & Defense → beaconing detection.
- **Control 17** Incident Response Management → playbooks.
- CIS is the "where do I start" list; ISO/NIST are the "how do I govern it" frameworks.

## COBIT 2019
- Governance/management of enterprise IT. Relevant objectives:
  **DSS02** (manage service requests/incidents), **DSS05** (manage security services),
  **APO12** (manage risk), **APO13** (manage security).
- COBIT answers *"is security governed and measured?"* — metrics, RACI, maturity.

## SABSA
- Risk- and business-driven **security architecture** methodology.
- Layered model: Contextual → Conceptual → Logical → Physical → Component → Operational.
- The "Operational" layer is exactly SOC monitoring. Use SABSA to justify *why* a
  control exists by tracing it to a business attribute/risk.

## Risk management & TRA
- **Risk = Likelihood × Impact.** The triage score (`severity × confidence ×
  asset_criticality`) is a SOC-runtime expression of exactly this.
- **TRA (Threat Risk Assessment)** — common in Canadian public sector (aligned to
  **CCCS / ITSG-33**, the Government of Canada control profile based on NIST 800-53):
  identify assets → threats → vulnerabilities → likelihood/impact → safeguards →
  residual risk.
- **Talking point:** "Asset criticality in my triage model is the same input a TRA
  produces — I'm operationalising the risk assessment in real time."

## Quick contrast cheat-sheet
- **NIST CSF** = functions/outcomes · **800-61** = IR process · **ISO 27001** = ISMS ·
  **CIS** = prioritised controls · **COBIT** = governance · **SABSA** = architecture ·
  **ATT&CK** = adversary behaviours · **TRA/ITSG-33** = risk assessment method.
