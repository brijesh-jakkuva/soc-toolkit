"""Detection Failure Analysis — attacks that evade current rules.

For each failure scenario, explains:
  - What the attack does
  - Why the current rule misses it
  - What the fix is (rule tuning, new rule, or new log source)
  - How an analyst would catch it manually
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class FailureAnalysis:
    scenario_id: str
    scenario_name: str
    attack_description: str
    why_missed: str
    fix: str
    analyst_workaround: str
    severity: str  # "HIGH", "MEDIUM", "LOW"


FAILURE_SCENARIOS: dict[str, FailureAnalysis] = {
    "fail_slow_brute_force": FailureAnalysis(
        scenario_id="fail_slow_brute_force",
        scenario_name="Slow Brute Force (Below Threshold)",
        attack_description=(
            "Attacker tries 3 passwords per account across many accounts from the same IP. "
            "No single account hits the 5-failure threshold, so no alert fires. "
            "This is a classic low-and-slow password spray."
        ),
        why_missed=(
            "Rule SOC-AUTH-001 requires >= 5 failed sign-ins for the same account within "
            "10 minutes. This attack uses only 3 attempts per account — just below threshold. "
            "The rule has no cross-account correlation (same IP, many accounts)."
        ),
        fix=(
            "1. Lower threshold from 5 to 3 (increases FPs but catches slow sprays). "
            "2. Add a NEW rule: 'Same source IP, 3+ different accounts with failures in 30 min' "
            " — this catches the cross-account pattern without per-account threshold changes. "
            "3. Add geo-velocity check: same account, two countries in short window."
        ),
        analyst_workaround=(
            "An analyst reviewing sign-in logs would notice: same source IP (198.51.100.55), "
            "multiple different accounts, all failures, spread over 2 hours. "
            "Manual query: 'show me all failed sign-ins from the same IP grouped by account' "
            "reveals the pattern instantly."
        ),
        severity="HIGH",
    ),
    "fail_slow_beacon": FailureAnalysis(
        scenario_id="fail_slow_beacon",
        scenario_name="High-Jitter C2 Beaconing",
        attack_description=(
            "Compromised host beacons to C2 server at irregular intervals with high jitter "
            "(40% variation). The beacon is real but the timing is randomized to evade "
            "statistical detection."
        ),
        why_missed=(
            "Rule SOC-NET-004 detects beaconing by checking if connection intervals have "
            "low variance (jitter < 15%). This attack uses 40% jitter — well above the "
            "threshold. The rule looks for machine-like regularity; this attacker adds "
            "human-like randomness."
        ),
        fix=(
            "1. Lower jitter threshold from 15% to 45% (catches this attack but may increase FPs). "
            "2. Add statistical anomaly: flag any host with 5+ connections to the same external "
            "  IP regardless of timing — use bytes sent/received ratio as secondary signal. "
            "3. Add domain reputation: if the destination IP resolves to a known-bad domain, "
            "  alert regardless of beaconing pattern."
        ),
        analyst_workaround=(
            "An analyst would notice: same internal host (WS-SALES-014) connecting to the same "
            "external IP (45.137.21.9) repeatedly over hours. Even without regular timing, "
            "the repetition itself is suspicious. Checking threat intel on the destination IP "
            "confirms it's a known C2 server."
        ),
        severity="HIGH",
    ),
    "fail_encrypted_c2": FailureAnalysis(
        scenario_id="fail_encrypted_c2",
        scenario_name="Encrypted C2 Over Legitimate CDN",
        attack_description=(
            "Attacker tunnels C2 traffic through a legitimate cloud CDN (e.g., Azure Front Door, "
            "Cloudflare). The destination IP is a known-good Microsoft/Azure address. "
            "Traffic is encrypted HTTPS with no beaconing pattern."
        ),
        why_missed=(
            "Rule SOC-NET-004 looks for repeated connections to the same external IP with "
            "regular timing. This attack has: (1) irregular timing, (2) destination is a "
            "known-good CDN IP (13.107.42.14 = Microsoft), (3) encrypted so no payload "
            "inspection. The rule has no concept of 'suspicious domain behind CDN IP'."
        ),
        fix=(
            "1. Add DNS log analysis: resolve the domain behind each connection, check domain "
            "  reputation and age (newly registered domains are high-risk). "
            "2. Add SNI inspection: extract the TLS Server Name Indicator to see the actual "
            "  domain being contacted, not just the CDN IP. "
            "3. Add behavioral baseline: flag any host that starts talking to a new external "
            "  IP it's never contacted before, especially with irregular timing."
        ),
        analyst_workaround=(
            "An analyst would: (1) check the destination IP — it's Microsoft, so low risk at "
            "first glance. (2) But notice the host (WS-SALES-014) never talked to this IP "
            "before today. (3) Run a DNS reverse lookup or check proxy logs for the actual "
            "domain. (4) Find the domain was registered 3 days ago — that's the real C2."
        ),
        severity="MEDIUM",
    ),
}


def get_failure(scenario_id: str) -> FailureAnalysis | None:
    return FAILURE_SCENARIOS.get(scenario_id)


def get_all_failures() -> list[FailureAnalysis]:
    return list(FAILURE_SCENARIOS.values())
