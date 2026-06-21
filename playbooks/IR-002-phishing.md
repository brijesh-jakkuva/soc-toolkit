# IR Playbook 002 — Phishing (email delivered / link clicked)

**MITRE:** T1566.002 (Spearphishing Link)
**Detection:** `SOC-MAIL-002` / Sentinel `02_phishing_click.kql`
**Owner:** Tier 1 triage → Tier 2 on confirmed click

---

## 1. Detection & triage
1. Validate the mail verdict (phish/malicious) and whether the URL was **clicked**.
2. Determine scope: how many recipients received the same campaign
   (`EmailEvents` by `NetworkMessageId` / sender / subject / URL).
3. False positives: phishing-**simulation** platforms, analyst sandbox detonation.

## 2. Containment
- [ ] **Soft-delete / purge** the message from all mailboxes (Defender for O365 remediation).
- [ ] If clicked: **reset credentials + revoke sessions** for the recipient.
- [ ] Block sender domain and the URL/destination IP at mail gateway + proxy.

## 3. Eradication
- [ ] Inspect the endpoint for payload download / execution (pivot to EDR).
- [ ] Remove any attacker-created inbox rules, forwarding, OAuth app consents.
- [ ] Update mail-flow rules / tune the detection that missed it on delivery.

## 4. Recovery
- [ ] Restore normal account access after reset + MFA re-registration.
- [ ] Confirm mailbox integrity (no auto-forward to external).

## 5. Hardening
- Safe Links / Safe Attachments, anti-spoofing (DMARC/DKIM/SPF) enforcement.
- Targeted **awareness coaching** for clickers; track click-rate trend.

## 6. Documentation & comms
- Log IOCs (sender, URL, IP, hash), scope, and actions.
- Notify affected users; status update to Manager, Cybersecurity.

**Why containment may be *held*:** for high-criticality identities (e.g. exec/admin)
auto-containment is withheld and routed for **manual authorisation** to avoid
disrupting a VIP without confirmation — see `soc/containment.py` guardrail.
