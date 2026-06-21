"""Enrichment — turn an alert into investigation-ready context.

Tier 2 work starts here: extract Indicators of Compromise (IOCs), enrich them
with (mock) threat-intel and asset context, and attach MITRE ATT&CK mapping.
In a real SOC this is where you'd query VirusTotal, AbuseIPDB, MISP, GeoIP, the
CMDB, and your EDR for prevalence.
"""
from __future__ import annotations

import re

from .models import Alert, IOC
from . import mitre

# Lightweight extractors. Order matters: hashes before generic tokens, etc.
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)
_HASH = re.compile(r"\b[a-f0-9]{64}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{32}\b", re.I)
_EMAIL = re.compile(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b", re.I)
_URL = re.compile(r"https?://[^\s\"']+", re.I)

# Mock threat-intel: in production these come from feeds (MISP, commercial TI).
KNOWN_BAD = {
    "185.220.101.45": "Known Tor exit / brute-force source (AbuseIPDB 100%)",
    "45.137.21.9": "C2 infrastructure, malware family 'AsyncRAT'",
    "malicious-login.com": "Credential-harvesting domain (phishing kit)",
    "evil-c2.net": "Known C2 domain",
}

# RFC1918 / loopback — never treat internal IPs as external IOCs.
_INTERNAL_PREFIXES = ("10.", "192.168.", "172.16.", "172.17.", "172.18.",
                      "172.19.", "172.2", "172.30.", "172.31.", "127.")


def _is_internal(ip: str) -> bool:
    return ip.startswith(_INTERNAL_PREFIXES)


def extract_iocs(alert: Alert) -> list[IOC]:
    """Pull IOCs out of an alert's events and raw payloads."""
    iocs: dict[tuple, IOC] = {}

    def add(t: str, v: str, ctx: str = "") -> None:
        key = (t, v)
        if key not in iocs:
            iocs[key] = IOC(type=t, value=v, context=ctx or _intel(v))

    for ev in alert.events:
        blob = " ".join(str(x) for x in [ev.src_ip, ev.dst_ip, ev.user, ev.host]
                        if x) + " " + " ".join(f"{k}={v}" for k, v in ev.raw.items())

        for ip in _IPV4.findall(blob):
            if not _is_internal(ip):
                add("ip", ip)
        for h in _HASH.findall(blob):
            add("hash", h)
        for url in _URL.findall(blob):
            add("url", url.rstrip(".,)\"'"))
        for email in _EMAIL.findall(blob):
            add("email", email)
        # domains last and only if not already part of an email/url match
        for dom in _DOMAIN.findall(blob):
            if "@" not in blob[max(0, blob.find(dom) - 1): blob.find(dom)]:
                if dom in KNOWN_BAD:
                    add("domain", dom)

        # explicit fields that are unambiguous IOCs
        if ev.user:
            add("account", ev.user, "Affected/abused account")

    return list(iocs.values())


def _intel(value: str) -> str:
    """Mock threat-intel lookup.

    Exact match first, then substring (so a URL inherits the verdict of a
    known-bad domain embedded in it).
    """
    if value in KNOWN_BAD:
        return KNOWN_BAD[value]
    for bad, ctx in KNOWN_BAD.items():
        if bad in value:
            return f"contains known-bad indicator '{bad}': {ctx}"
    return "No prior intel (benign or unknown)"


def attack_context(alert: Alert) -> str:
    """Render the MITRE ATT&CK mapping for an alert."""
    return mitre.summarise(alert.mitre_techniques)
