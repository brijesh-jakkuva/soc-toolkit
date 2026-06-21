# IR Playbook 004 — Lateral Movement (valid accounts / remote services)

**MITRE:** T1021.002 (SMB/Admin Shares), T1570 (Lateral Tool Transfer), T1078
**Detection:** `SOC-NET-005` / Sentinel `04_lateral_movement.kql`
**Owner:** Tier 2 — high blast-radius, likely active intrusion

---

## 1. Detection & analysis
1. Confirm one account performing **network logons (type 3)** across ≥2 hosts in a
   short window, especially with **PsExec-style service installs** (EventID 7045).
2. Note whether a **domain controller** is among the targets — raises severity to Critical.
3. Determine the account type: service account abuse vs. stolen user credential.
4. Reconstruct the **authentication graph**: source host → targets, NTLM vs Kerberos
   (NTLM network logons can indicate pass-the-hash).

## 2. Containment
- [ ] **Disable the account** and reset its credentials (and any tied service principals).
- [ ] **Isolate** the source host and confirmed targets.
- [ ] Remove attacker-installed services (PSEXESVC) and new local admins.
- [ ] For DC involvement: engage IT + escalate — consider KRBTGT reset planning.

## 3. Eradication
- [ ] Hunt for additional footholds (scheduled tasks, WMI subs, new accounts).
- [ ] Validate no golden/silver-ticket conditions; review privileged group changes.

## 4. Recovery
- [ ] Rebuild compromised hosts; restore from clean backups.
- [ ] Rotate credentials broadly if domain compromise suspected.

## 5. Hardening
- Tier-0 isolation, LAPS for local admin passwords, restrict NTLM, enforce SMB signing.
- Privileged Access Workstations (PAW) + just-in-time admin (PIM).

## 6. Documentation & comms
- Detailed timeline + scope (which hosts, which data), IOCs, all actions.
- Escalate to Manager, Cybersecurity and incident commander; this is a major incident.

**Why this auto-escalates instead of auto-contains:** the engine's guardrail
(`AUTO_CONTAIN_MAX_CRITICALITY`) refuses to auto-isolate criticality-5 assets
(e.g. DC01) — isolating a DC blindly causes an outage. It is routed for manual,
change-controlled authorisation.
