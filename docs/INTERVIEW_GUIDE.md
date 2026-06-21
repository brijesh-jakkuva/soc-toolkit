# Interview Guide — talking points for the SOC Tier 1 & 2 role

How to use this: skim the JD crosswalk so you can point at *something concrete*
for every responsibility, then rehearse the Q&A and the 2-minute project pitch.

---

## 2-minute project pitch (memorise the shape, not the words)

> "To prep for this role I built a complete **SOC Toolkit** in Python. It
> takes raw logs from four sources — Entra ID, Defender for Office, Defender for
> Endpoint, and Windows/firewall — **normalises** them into one schema, runs
> **detections** mapped to MITRE ATT&CK, then **triages** the alerts with a
> risk-based score of *severity × confidence × asset criticality*. For each real
> alert it **enriches** with IOCs and threat intel, builds an **incident** with a
> timeline and root cause, and runs **guardrailed auto-containment** — it will
> isolate a workstation automatically but *escalates* a domain controller for
> human authorisation. I also wrote the deployable artifacts a SOC actually
> uses: **Sigma rules, Sentinel KQL, analytics-rule templates, and four NIST
> 800-61 incident-response playbooks.** It runs end-to-end with one command and
> has a test suite."

Then offer: *"Happy to walk through the brute-force or phishing case live."*

---

## JD responsibility → where it lives

| JD says | In this project |
|---------|-----------------|
| Real-time monitoring, triage, initial investigation | `pipeline.run_file`, `triage.py` |
| Continuously monitor SIEM alerts | `detection.run_all`, Sentinel KQL |
| Review & prioritise by severity/relevance | `triage.py` priority score |
| Identify false positives | confidence heuristic + `falsepositives:` in every Sigma rule |
| Escalate validated incidents | Tier 1→2 promotion in `pipeline.build_incident` |
| Analyse logs, identify IOCs | `enrichment.extract_iocs` |
| Contain low-impact incidents (isolation/disable) | `containment.py` (guardrailed) |
| Document investigations & outcomes | `Incident` + `reporting.render/to_dict` |
| Assist IT/users with routine issues | playbook comms sections |
| Determine root cause, recommend remediation | `pipeline._analyse` + playbooks |
| Adjust SIEM rules / correlation logic | `detections/` + analytics-rule template |
| System isolation/patching/eradication w/ IT | playbooks IR-003/004 |
| Review architectures for vulnerabilities | `docs/ARCHITECTURE.md` |
| SME for security initiatives | this guide + `docs/FRAMEWORKS.md` |
| Red/Purple/Blue team exercises | MITRE mapping enables purple-team gap analysis |
| Communicate to diverse stakeholders | playbook comms + incident reports |
| Manage multiple incidents, status to Manager | the queue view; per-incident status field |

## "Must have" → evidence

| Requirement | How you speak to it |
|-------------|--------------------|
| Frameworks: ISO 27001/2, NIST, CIS, COBIT, SABSA | `docs/FRAMEWORKS.md` cheat-sheet |
| Risk management / TRA | triage score *is* likelihood×impact; TRA ↔ ITSG-33 |
| OS/network security, firewalls, IDS/IPS, PKI, IAM, RBAC, malware defense | scenarios + architecture doc |
| **Azure: Defender XDR, EDR, Sentinel** | Sentinel KQL, analytics-rule JSON, MDE isolation in containment |
| Deliver SME materials to diverse audiences | the docs + playbooks themselves |

---

## Likely questions & strong answers

**Q: Walk me through how you'd triage an alert.**
A: Validate it's real (not a known FP), establish scope (one entity or many),
score it by severity, my confidence it's a true positive, and the criticality of
the affected asset. High-priority and validated → escalate to Tier 2 with the
evidence I've gathered. I document as I go so the handover is clean.

**Q: How do you tell a false positive from a real incident?**
A: Context. A user fat-fingering a password is one IP, business hours, no success
from a new geo. A spray is many accounts from a hostile ASN. I encode that as a
confidence score and every detection I write ships with documented false-positive
conditions and allowlists (e.g. phishing-simulation platforms, sanctioned PsExec).

**Q: What's an IOC, and what do you do with one?**
A: An observable that indicates compromise — IP, domain, URL, file hash, account.
I extract them, enrich against threat intel, check fleet-wide prevalence, then use
them to scope the incident and to block (perimeter/proxy/EDR custom indicators).

**Q: You get a Defender EDR alert for malicious PowerShell. Now what?**
A: IR-003. Triage the process tree (Office spawning encoded PowerShell is a classic
chain), check for beaconing, pull the hash for prevalence. Contain by isolating the
device — but capture volatile evidence first — block the C2, reset creds used on the
host, then eradicate persistence and re-image if confirmed, and hunt the fleet.

**Q: When would you NOT auto-contain?**
A: When the blast radius of the action exceeds the incident. Auto-isolating a
domain controller causes an outage, so my engine refuses to auto-contain
criticality-5 assets and routes them for change-controlled human authorisation.
Automation should be safe by default.

**Q: Difference between Sigma and a Sentinel analytics rule?**
A: Sigma is vendor-neutral detection logic you convert to many SIEMs; a Sentinel
analytics rule is the deployed, scheduled KQL with entity mappings, MITRE tactics,
and incident-grouping config. I keep detections in Sigma for portability and
implement/tune them as KQL in Sentinel.

**Q: How do MITRE ATT&CK and purple teaming fit together?**
A: ATT&CK gives a shared technique vocabulary. In a purple-team exercise red emulates
a technique, blue verifies the detection fires; any gap becomes a new detection. I
map every rule to a technique so coverage is measurable.

**Q: How do you prioritise when 5 incidents land at once?**
A: By risk-adjusted priority, not arrival order. A Medium on a DC can outrank a High
on a test box. I work highest-priority first, give the Manager a rolled-up status,
and park/automate the low-confidence noise.

**Q: NIST CSF vs 800-61?**
A: CSF is outcomes across Govern/Identify/Protect/Detect/Respond/Recover — good for
program-level coverage conversations. 800-61 is the tactical incident-handling
lifecycle I actually run a case on. I use both: 800-61 per incident, CSF to report
posture.

**Q: A user says "I think I clicked a bad link." First five minutes?**
A: Reassure and gather (which link, when, did they enter credentials). In parallel:
find the email, check the verdict and who else got it, see if the URL was clicked at
the proxy. If credentials were entered → reset + revoke sessions immediately, purge
the mail org-wide, block the indicators. Then document and coach.

---

## Honest framing (use this if asked about the project's limits)
"It's a teaching model, not a production SIEM — batch files instead of live
connectors, mock threat intel, and simplified detections. I built it to reason
about the *workflow and trade-offs* end-to-end, and I can talk about exactly what
I'd change to productionise it (streaming ingestion, real TI, correlation, MTTD/MTTR
metrics, precision/recall testing)." See `docs/ARCHITECTURE.md`.

## Terms to be fluent in
SIEM/SOAR/XDR/EDR · IOC/IOA/TTP · MITRE ATT&CK tactic vs technique · dwell time ·
MTTD/MTTR · true/false positive/negative · containment vs eradication · pass-the-hash ·
beaconing/jitter · Conditional Access/MFA · Entra ID · ASIM · KQL · ITSG-33/CCCS ·
blast radius · least privilege/RBAC · defense-in-depth.
