# IR Playbook 001 — Brute Force / Password Spray (with possible compromise)

**MITRE:** T1110.003 (Password Spraying), T1078 (Valid Accounts)
**Detection:** `SOC-AUTH-001` / Sentinel `01_brute_force.kql`
**Owner:** Tier 1 detect & triage → Tier 2 if successful login follows

Aligned to **NIST SP 800-61r2** phases: Detection & Analysis → Containment →
Eradication → Recovery → Post-Incident.

---

## 1. Detection & triage (Tier 1, target < 15 min)
1. Confirm alert: ≥5 failed sign-ins for one account in 10 min.
2. Check for a **successful** sign-in for the same account after the failures.
   - **No success** → likely spray attempt; severity *Medium*. Continue monitoring, block source IP.
   - **Success** → assume **compromise**; raise to *High*, escalate to Tier 2.
3. Rule out false positives:
   - User who genuinely forgot password (single IP, business hours, no success from new geo).
   - Service account with stale credentials (recurring, same host).
4. Capture: UPN, source IP(s), geo/ASN, user agent, app, timestamps.

## 2. Containment (Tier 2)
- [ ] **Disable the account** in Entra ID and **revoke refresh tokens / sessions**.
- [ ] Block the source IP at the perimeter; add to TI block list.
- [ ] If a session token was issued, treat any actions in that session as suspect.

## 3. Eradication
- [ ] Force password reset; require **MFA re-registration**.
- [ ] Review mailbox/inbox rules, app consents, MFA method changes the attacker may have added.
- [ ] Hunt for the same source IP / pattern against other accounts (spray is wide).

## 4. Recovery
- [ ] Re-enable the account after reset + MFA.
- [ ] Confirm no persistence (OAuth grants, forwarding rules) remains.

## 5. Hardening (root-cause remediation)
- Enforce **Conditional Access + MFA** for all users; **block legacy auth**.
- Enable **Entra ID smart lockout** and risky-sign-in policies (Identity Protection).
- Consider geo-fencing / named locations for admin accounts.

## 6. Documentation & comms
- Record timeline, IOCs, actions in the incident-management system.
- Notify the user and their manager; brief **Manager, Cybersecurity** on status.
- If personal data may be exposed, engage privacy per breach-notification obligations.

**SLA targets:** triage 15 min · containment 1 h (High) · post-incident review within 5 business days.
