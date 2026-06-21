#!/usr/bin/env python3
"""SOC Toolkit — Detection & Response Platform.

A complete SOC workflow in 8 tabs:
    1. Live Queue         — Tier 1 alert queue with severity/status charts
    2. ATT&CK Coverage    — MITRE heat map + technique table + gap analysis
    3. Incident Detail     — Deep-dive into a single incident
    4. SOC Metrics        — MTTD, MTTR, FP rate, coverage, rule performance
    5. Run & Inspect       — Execute a scenario and see results inline
    6. Executive Summary  — Plain-English narrative for non-technical stakeholders
    7. FP Test Lab        — How false-positive heuristics suppress noise
    8. Detection Failures — Attacks that evade rules and how to fix them
"""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# ── bootstrap ──────────────────────────────────────────────────────────────
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from soc.models import Status  # noqa: E402
from src import data, metrics, attack_map, executive_report, detection_failures  # noqa: E402

# ── page config ────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="SOC Toolkit",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── custom CSS (dark terminal aesthetic) ───────────────────────────────────
st.markdown("""
<style>
    .main-header {
        font-size: 28px; font-weight: 700; color: #00FF41;
        text-align: center; margin-bottom: 4px; font-family: monospace;
    }
    .sub-header {
        font-size: 13px; color: #8B949E; text-align: center;
        margin-bottom: 20px; font-family: monospace;
    }
    .kpi-card {
        background: #161B22; border-left: 4px solid #00FF41;
        border-radius: 4px; padding: 12px 16px; margin: 4px 0;
    }
    .kpi-label { font-size: 11px; color: #8B949E; text-transform: uppercase; }
    .kpi-value { font-size: 24px; font-weight: 700; color: #C9D1D9; }
    .kpi-sub   { font-size: 11px; color: #6E7681; }
    .alert-high   { color: #F85149; }
    .alert-med    { color: #D29922; }
    .alert-low    { color: #3FB950; }
    .stTabs [data-baseweb="tab-list"] { gap: 4px; }
    .stTabs [data-baseweb="tab"] {
        background: #161B22; border-radius: 4px 4px 0 0;
        padding: 8px 16px; font-family: monospace; font-size: 13px;
    }
    .stTabs [aria-selected="true"] {
        background: #1F2933 !important; color: #00FF41 !important;
    }
</style>
""", unsafe_allow_html=True)

st.markdown('<div class="main-header">🛡️ SOC Toolkit</div>',
            unsafe_allow_html=True)
st.markdown('<div class="sub-header">Detection → Triage → Investigation → Containment → Reporting</div>',
            unsafe_allow_html=True)

# ── sidebar ─────────────────────────────────────────────────────────────────
st.sidebar.markdown("## ⚙️ Controls")
st.sidebar.markdown("---")

REAL_SCENARIOS = ["brute_force", "phishing", "malware", "lateral_movement"]

SCENARIO_LABELS = {
    "brute_force": "🔴 Brute Force (T1110)",
    "phishing": "🔴 Phishing (T1566)",
    "malware": "🔴 Malware + C2 (T1059/T1071)",
    "lateral_movement": "🔴 Lateral Movement (T1021)",
    "fp_admin_powershell": "⚪ FP: Admin PowerShell",
    "fp_vpn_travel": "⚪ FP: VPN Travel",
    "fp_scheduled_task": "⚪ FP: Scheduled Task",
    "fp_bulk_email": "⚪ FP: Bulk Email",
}

selected_scenario = st.sidebar.selectbox(
    "Scenario", REAL_SCENARIOS,
    format_func=lambda x: SCENARIO_LABELS.get(x, x),
)
st.sidebar.markdown("---")
st.sidebar.caption("SOC Toolkit v1.1 — Python stdlib + Streamlit")

# ── run pipeline ────────────────────────────────────────────────────────────
with st.spinner("Running pipeline..."):
    queue, incidents = data.run_scenario(selected_scenario)

# ── tabs ────────────────────────────────────────────────────────────────────
tab1, tab2, tab3, tab4, tab5, tab6, tab7, tab8 = st.tabs(
    ["📋 Live Queue", "🗺️ ATT&CK Coverage", "🔍 Incident Detail",
     "📊 SOC Metrics", "▶️ Run & Inspect", "📰 Executive Summary",
     "🧪 FP Test Lab", "⚠️ Detection Failures"]
)

# ═══════════════════════════════════════════════════════════════════════════
# TAB 1 — Live Queue
# ═══════════════════════════════════════════════════════════════════════════
with tab1:
    st.subheader("Alert Queue — Tier 1 View")

    if not queue:
        st.info("No alerts. Run a scenario from the sidebar or the Run tab.")
    else:
        # KPI row
        summary = metrics.queue_summary(queue)
        c1, c2, c3, c4 = st.columns(4)
        c1.markdown(f"""<div class="kpi-card">
            <div class="kpi-label">Total Alerts</div>
            <div class="kpi-value">{summary['total_alerts']}</div>
        </div>""", unsafe_allow_html=True)
        c2.markdown(f"""<div class="kpi-card">
            <div class="kpi-label">Needs Attention</div>
            <div class="kpi-value alert-high">{summary['needs_attention']}</div>
        </div>""", unsafe_allow_html=True)
        c3.markdown(f"""<div class="kpi-card">
            <div class="kpi-label">High/Critical</div>
            <div class="kpi-value alert-high">{summary['by_severity'].get('High', 0) + summary['by_severity'].get('Critical', 0)}</div>
        </div>""", unsafe_allow_html=True)
        c4.markdown(f"""<div class="kpi-card">
            <div class="kpi-label">Contained</div>
            <div class="kpi-value alert-low">{summary['by_status'].get('Contained', 0)}</div>
        </div>""", unsafe_allow_html=True)

        st.markdown("")

        # Charts row
        col_l, col_r = st.columns(2)

        sev_df = metrics.severity_series(queue)
        if not sev_df.empty:
            fig_sev = px.bar(sev_df, x="severity", y="count", title="Alerts by Severity",
                             color="severity",
                             color_discrete_map={
                                 "Info": "#6E7681", "Low": "#3FB950",
                                 "Medium": "#D29922", "High": "#F85149",
                                 "Critical": "#FF0040",
                             },
                             text="count")
            fig_sev.update_traces(textposition="outside")
            fig_sev.update_layout(showlegend=False, height=300,
                                  paper_bgcolor="rgba(0,0,0,0)",
                                  plot_bgcolor="rgba(0,0,0,0)",
                                  font_color="#C9D1D9")
            col_l.plotly_chart(fig_sev, use_container_width=True)

        status_df = metrics.status_series(queue)
        if not status_df.empty:
            fig_status = px.pie(status_df, names="status", values="count",
                                title="Alerts by Status",
                                color="status",
                                color_discrete_map={
                                    "Contained": "#3FB950",
                                    "Escalated": "#D29922",
                                    "Triaged": "#58A6FF",
                                    "False Positive": "#6E7681",
                                },
                                hole=0.4)
            fig_status.update_layout(height=300, paper_bgcolor="rgba(0,0,0,0)",
                                     font_color="#C9D1D9")
            col_r.plotly_chart(fig_status, use_container_width=True)

        # FP banner if applicable
        fp_count = sum(1 for a in queue if a.status.value == "False Positive")
        if fp_count > 0:
            st.warning(f"⚠️ {fp_count} alert(s) flagged as **False Positive** — "
                       "low-confidence detections that were likely benign. "
                       "See Executive Summary for details.")

        # Queue table
        st.markdown("#### Queue (priority-sorted)")
        q_df = metrics.rule_stats(queue)
        if not q_df.empty:
            display_cols = ["priority_score", "severity", "status", "rule_id",
                            "entity", "title", "confidence", "mitre"]
            q_df = q_df[[c for c in display_cols if c in q_df.columns]]
            q_df = q_df.rename(columns={
                "priority_score": "Priority", "rule_id": "Rule",
                "entity": "Entity", "mitre": "MITRE",
                "severity": "Severity", "status": "Status",
                "confidence": "Confidence", "title": "Title",
            })

            def sev_color(val):
                return {"High": "color: #F85149", "Critical": "color: #FF0040",
                        "Medium": "color: #D29922", "Low": "color: #3FB950"}.get(val, "")

            st.dataframe(q_df.style.map(sev_color, subset=["Severity"]),
                         use_container_width=True, hide_index=True)

# ═══════════════════════════════════════════════════════════════════════════
# TAB 2 — ATT&CK Coverage
# ═══════════════════════════════════════════════════════════════════════════
with tab2:
    st.subheader("MITRE ATT&CK Coverage & Gap Analysis")

    matrix = attack_map.coverage_matrix()
    tech_table = attack_map.technique_table()

    c1, c2, c3 = st.columns(3)
    cov = metrics.attack_coverage(incidents)
    c1.markdown(f"""<div class="kpi-card">
        <div class="kpi-label">Techniques Covered</div>
        <div class="kpi-value">{cov['covered']} / {cov['total']}</div>
    </div>""", unsafe_allow_html=True)
    c2.markdown(f"""<div class="kpi-card">
        <div class="kpi-label">Coverage</div>
        <div class="kpi-value">{cov['coverage_pct']}%</div>
    </div>""", unsafe_allow_html=True)
    c3.markdown(f"""<div class="kpi-card">
        <div class="kpi-label">Tactics Covered</div>
        <div class="kpi-value">{len(set(t[0] for t in attack_map.OUR_TECHNIQUES))} / {len(attack_map.TACTICS)}</div>
    </div>""", unsafe_allow_html=True)

    st.markdown("")

    col_l, col_r = st.columns([2, 1])

    # Heat map
    if not matrix.empty:
        fig = px.imshow(matrix.values,
                        labels=dict(x="Technique", y="Tactic", color="Detected"),
                        x=matrix.columns.tolist(),
                        y=matrix.index.tolist(),
                        color_continuous_scale=["#161B22", "#00FF41"],
                        aspect="auto",
                        title="ATT&CK Technique Coverage")
        fig.update_layout(
            height=400, paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)", font_color="#C9D1D9",
            font_size=10, xaxis_tickangle=-45,
        )
        fig.update_traces(hovertemplate="Tactic: %{y}<br>Technique: %{x}<br>Detected: %{z}<extra></extra>")
        col_l.plotly_chart(fig, use_container_width=True)

    # Technique table
    with col_r:
        st.markdown("#### Covered Techniques")
        st.dataframe(tech_table, use_container_width=True, hide_index=True)

    st.markdown("---")

    # ── Gap Analysis ─────────────────────────────────────────────────────────
    st.markdown("#### Detection Roadmap — Gaps & Recommendations")
    st.markdown("""
    Gap analysis drives our detection roadmap. Each tactic below has no detection
    rule today. Recommendations are prioritized by risk: **HIGH** = active attack
    vector we should detect now, **MEDIUM** = important, **LOW** = nice-to-have.
    """)

    covered_tactics = set(t[0] for t in attack_map.OUR_TECHNIQUES)
    gaps = [t for t in attack_map.TACTICS if t not in covered_tactics]

    if not gaps:
        st.success("All tactics have at least one detection.")
    else:
        for tactic in gaps:
            recs = attack_map.GAP_RECOMMENDATIONS.get(tactic, [])
            if not recs:
                continue
            with st.expander(f"**{tactic}** ({len(recs)} recommended)"):
                for rec in recs:
                    priority_color = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}.get(
                        rec["priority"], "⚪")
                    st.markdown(f"""{priority_color} **`{rec['technique']}` — {rec['name']}** ({rec['priority']} priority)
                    > {rec['description']}""")

# ═══════════════════════════════════════════════════════════════════════════
# TAB 3 — Incident Detail
# ═══════════════════════════════════════════════════════════════════════════
with tab3:
    st.subheader("Incident Deep-Dive — Tier 2 Investigation")

    if not incidents:
        st.info("No incidents. Run a scenario first.")
    else:
        incident_options = {f"{inc.id} — {inc.alert.title}": inc for inc in incidents}
        chosen_key = st.selectbox("Select an incident", list(incident_options))
        inc = incident_options[chosen_key]

        a = inc.alert

        # Header
        c1, c2, c3, c4, c5 = st.columns(5)
        c1.markdown(f"""<div class="kpi-card">
            <div class="kpi-label">Severity</div>
            <div class="kpi-value {'alert-high' if a.severity >= 3 else 'alert-med'}">{a.severity.label}</div>
        </div>""", unsafe_allow_html=True)
        c2.markdown(f"""<div class="kpi-card">
            <div class="kpi-label">Status</div>
            <div class="kpi-value">{a.status.value}</div>
        </div>""", unsafe_allow_html=True)
        c3.markdown(f"""<div class="kpi-card">
            <div class="kpi-label">Priority</div>
            <div class="kpi-value">{a.priority_score}</div>
        </div>""", unsafe_allow_html=True)
        c4.markdown(f"""<div class="kpi-card">
            <div class="kpi-label">Confidence</div>
            <div class="kpi-value">{a.confidence:.0%}</div>
        </div>""", unsafe_allow_html=True)
        c5.markdown(f"""<div class="kpi-card">
            <div class="kpi-label">Tier</div>
            <div class="kpi-value">Tier {inc.tier}</div>
        </div>""", unsafe_allow_html=True)

        st.markdown(f"**Entity:** `{a.entity}`  |  **Rule:** `{a.rule_id}`  |  **Asset Criticality:** {a.asset_criticality}/5")
        st.markdown(f"**Description:** {a.description}")

        # MITRE
        st.markdown("**MITRE ATT&CK:** " + " · ".join(
            f"`{t}`" for t in a.mitre_techniques))

        st.markdown("---")

        # IOCs
        ioc_df = metrics.ioc_summary([inc])
        if not ioc_df.empty:
            st.markdown(f"#### Indicators of Compromise ({len(ioc_df)})")
            st.dataframe(ioc_df[["type", "value", "context"]],
                         use_container_width=True, hide_index=True)

        # Timeline
        st.markdown("#### Investigation Timeline")
        for step in inc.timeline:
            st.markdown(f"- {step}")

        # Containment
        st.markdown("#### Containment Actions")
        if inc.containment_actions:
            for action in inc.containment_actions:
                st.markdown(f"- [x] {action}")
        else:
            st.markdown("_No automated containment — see timeline for rationale._")

        # Root cause + recommendations
        if inc.root_cause:
            st.markdown("#### Root Cause")
            st.markdown(inc.root_cause)
        if inc.recommendations:
            st.markdown("#### Recommendations")
            for rec in inc.recommendations:
                st.markdown(f"- {rec}")

# ═══════════════════════════════════════════════════════════════════════════
# TAB 4 — SOC Metrics
# ═══════════════════════════════════════════════════════════════════════════
with tab4:
    st.subheader("SOC Performance Metrics")

    if not queue:
        st.info("No data. Run a scenario first.")
    else:
        # Time metrics
        mttd = metrics.compute_mttd(queue)
        mttr = metrics.compute_mttr(incidents)
        fp = metrics.fp_rate(queue)
        cov = metrics.attack_coverage(incidents)

        c1, c2, c3, c4 = st.columns(4)
        c1.markdown(f"""<div class="kpi-card">
            <div class="kpi-label">Mean MTTD</div>
            <div class="kpi-value">{mttd['mean_mttd_min']} min</div>
            <div class="kpi-sub">min {mttd['min_mttd_min']} / max {mttd['max_mttd_min']}</div>
        </div>""", unsafe_allow_html=True)
        c2.markdown(f"""<div class="kpi-card">
            <div class="kpi-label">Mean MTTR</div>
            <div class="kpi-value">{mttr['mean_mttr_min']} min</div>
            <div class="kpi-sub">min {mttr['min_mttr_min']} / max {mttr['max_mttr_min']}</div>
        </div>""", unsafe_allow_html=True)
        c3.markdown(f"""<div class="kpi-card">
            <div class="kpi-label">False Positive Rate</div>
            <div class="kpi-value {'alert-low' if fp['fp_pct'] < 20 else 'alert-med' if fp['fp_pct'] < 50 else 'alert-high'}">{fp['fp_pct']}%</div>
            <div class="kpi-sub">{fp['fp_count']} FP / {fp['tp_count']} TP</div>
        </div>""", unsafe_allow_html=True)
        c4.markdown(f"""<div class="kpi-card">
            <div class="kpi-label">ATT&CK Coverage</div>
            <div class="kpi-value">{cov['coverage_pct']}%</div>
            <div class="kpi-sub">{cov['covered']} / {cov['total']} techniques</div>
        </div>""", unsafe_allow_html=True)

        st.markdown("")

        # Rule performance table
        st.markdown("#### Detection Rule Performance")
        r_df = metrics.rule_stats(queue)
        if not r_df.empty:
            display = r_df[["rule_id", "severity", "confidence", "priority_score",
                            "status", "entity", "mitre"]].copy()
            display = display.rename(columns={
                "rule_id": "Rule", "mitre": "MITRE",
                "severity": "Severity", "status": "Status",
                "confidence": "Confidence", "priority_score": "Priority",
                "entity": "Entity",
            })
            st.dataframe(display, use_container_width=True, hide_index=True)

        st.markdown("")

        # IOC summary
        all_iocs = metrics.ioc_summary(incidents)
        if not all_iocs.empty:
            st.markdown(f"#### All IOCs ({len(all_iocs)} unique)")
            st.dataframe(all_iocs, use_container_width=True, hide_index=True)

# ═══════════════════════════════════════════════════════════════════════════
# TAB 5 — Run & Inspect
# ═══════════════════════════════════════════════════════════════════════════
with tab5:
    st.subheader("Run Scenario — End-to-End Demo")

    st.markdown(f"**Selected:** `{SCENARIO_LABELS.get(selected_scenario, selected_scenario)}`")

    if "fp_" in selected_scenario:
        st.info("ℹ️ This is a **False Positive** scenario. The events look suspicious "
                "but are actually benign. Watch how the system produces low-confidence "
                "alerts that get flagged for analyst review.")

    if st.button("▶️ Execute Pipeline", type="primary"):
        with st.spinner("Ingesting → Detecting → Triaging → Enriching → Containing → Reporting..."):
            q, incs = data.run_scenario(selected_scenario)

        st.success(f"Pipeline complete — {len(q)} alert(s), {len(incs)} incident(s)")

        from soc.ingest import load_events
        ev_path = ROOT / "data" / f"{selected_scenario}.jsonl"
        events = load_events(ev_path)
        st.markdown(f"**{len(events)}** raw events ingested and normalised.")

        if q:
            st.markdown("#### Generated Alerts")
            for a in q:
                sev_color = {"High": "🔴", "Critical": "🔴", "Medium": "🟡",
                             "Low": "🟢", "Info": "⚪"}.get(a.severity.label, "⚪")
                st.markdown(f"{sev_color} **{a.rule_id}** — {a.title}  "
                            f"| Severity: `{a.severity.label}`  "
                            f"| Confidence: `{a.confidence:.0%}`  "
                            f"| Priority: `{a.priority_score}`  "
                            f"| Status: `{a.status.value}`")

        if incs:
            st.markdown("#### Incidents Created")
            for inc in incs:
                with st.expander(f"**{inc.id}** — {inc.alert.title}"):
                    st.markdown(f"**Severity:** {inc.alert.severity.label}  |  "
                                f"**Status:** {inc.alert.status.value}  |  "
                                f"**Tier:** {inc.tier}")
                    st.markdown(f"**Entity:** `{inc.alert.entity}`")
                    st.markdown(f"**Description:** {inc.alert.description}")
                    if inc.root_cause:
                        st.markdown(f"**Root Cause:** {inc.root_cause}")
                    if inc.containment_actions:
                        st.markdown("**Containment:**")
                        for act in inc.containment_actions:
                            st.markdown(f"- {act}")
                    if inc.iocs:
                        st.markdown(f"**IOCs:** {len(inc.iocs)} extracted")
                        for ioc in inc.iocs:
                            st.markdown(f"  - `[{ioc.type}]` {ioc.value}")
    else:
        st.info("Click **Execute Pipeline** to run the selected scenario.")

# ═══════════════════════════════════════════════════════════════════════════
# TAB 6 — Executive Summary (Non-Technical)
# ═══════════════════════════════════════════════════════════════════════════
with tab6:
    st.subheader("Executive Summary — For Non-Technical Stakeholders")
    st.markdown("""
    This section translates technical security incidents into plain-English
    language that Managers, executives, and non-technical teams can understand.
    Each summary covers: **what happened**, **what we found**, **what we did**,
    and **current status**.
    """)

    if not incidents:
        st.info("No incidents to summarise. Run a scenario first.")
    else:
        st.markdown(f"**Scenario:** {SCENARIO_LABELS.get(selected_scenario, selected_scenario)}")
        st.markdown("")

        for inc in incidents:
            summary = executive_report.generate_summary(inc)
            st.markdown(summary.render())

        # Overall scenario verdict
        st.markdown("---")
        st.markdown("#### Overall Verdict")
        all_contained = all(i.alert.status == Status.CONTAINED for i in incidents)
        any_escalated = any(i.alert.status == Status.ESCALATED for i in incidents)
        any_fp = any(i.alert.status == Status.FALSE_POSITIVE for i in incidents)

        if any_fp:
            st.success("⚪ **False Positive** — The system correctly identified these "
                       "events as likely benign after analysis. No security risk. "
                       "Detection rules will be tuned to reduce similar noise.")
        elif all_contained:
            st.success("🟢 **Contained** — All incidents have been successfully "
                       "contained. Affected accounts or devices have been secured. "
                       "No ongoing risk.")
        elif any_escalated:
            st.warning("🟡 **Escalated** — Some incidents require manual review "
                       "or change-controlled actions (e.g., isolating critical "
                       "servers). The security team is coordinating with IT.")
        else:
            st.info(f"🔵 **Status:** {incidents[0].alert.status.value}")

        st.markdown("")
        st.markdown("#### What This Means for the Business")
        st.markdown("""
        - **No data was stolen or compromised** in these scenarios.
        - **Automated controls** (account disable, host isolation) acted within
          minutes of detection.
        - **Manual escalation** is used when automated action could disrupt
          business operations (e.g., isolating a domain controller).
        - **False positives** are expected and healthy — they show the system is
          sensitive enough to catch real attacks while analysts filter noise.
        """)

# ═══════════════════════════════════════════════════════════════════════════
# TAB 7 — FP Test Lab
# ═══════════════════════════════════════════════════════════════════════════
with tab7:
    st.subheader("False Positive Test Lab — How We Tune Detection Rules")
    st.markdown("""
    This tab shows how the system handles **benign activity that looks suspicious**.
    Each scenario below triggers a detection rule, but the system's **false-positive
    heuristics** correctly suppress or downgrade the alert. This is how a real SOC
    balances sensitivity (catching real attacks) with precision (not flooding
    analysts with noise).
    """)

    from soc import detection as _detection
    from soc.ingest import load_events

    fp_scenarios = [
        ("fp_admin_powershell", "Admin PowerShell (Signed, Admin Host)"),
        ("fp_vpn_travel", "VPN Travel (Cached Creds on Stale Devices)"),
        ("fp_scheduled_task", "Scheduled Task (Admin, Single Host)"),
        ("fp_bulk_email", "Bulk Internal Email (Clean SPF/DKIM)"),
    ]

    for scenario_key, scenario_label in fp_scenarios:
        st.markdown(f"#### {scenario_label}")
        ev_path = ROOT / "data" / f"{scenario_key}.jsonl"
        events = load_events(ev_path)

        # Run with FP suppression (normal mode)
        normal_alerts = _detection.run_all(events)

        # Run with FP detection to find suppressed alerts
        all_results = _detection.run_all_with_fp(events)
        suppressed = [r for r in all_results if r["suppressed"]]
        real = [r for r in all_results if not r["suppressed"]]

        c1, c2 = st.columns(2)

        with c1:
            st.markdown(f"**Events:** {len(events)} log entries")
            st.markdown(f"**Alerts after FP tuning:** {len(normal_alerts)}")
            if normal_alerts:
                for a in normal_alerts:
                    st.markdown(f"- `{a.rule_id}` — {a.title} (conf={a.confidence})")
            else:
                st.markdown("_No alerts — correctly suppressed ✅_")

        with c2:
            st.markdown(f"**Suppressed by FP heuristics:** {len(suppressed)}")
            for item in suppressed:
                a = item["alert"]
                st.markdown(f"- `{a.rule_id}` — {a.title}")
                st.markdown(f"  - _Reason:_ {item['reason']}")

        st.markdown("---")

# ═══════════════════════════════════════════════════════════════════════════
# TAB 8 — Detection Failures
# ═══════════════════════════════════════════════════════════════════════════
with tab8:
    st.subheader("Detection Failures — Attacks That Evade Current Rules")
    st.markdown("""
    Not every attack triggers an alert. This tab shows **real attacks that slip through**
    current detection rules — and exactly what needs to change to catch them.
    Understanding detection failures is how SOC teams improve.
    """)

    from soc import detection as _detection
    from soc.ingest import load_events

    failure_scenarios = detection_failures.get_all_failures()

    for failure in failure_scenarios:
        severity_emoji = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}.get(failure.severity, "⚪")
        st.markdown(f"#### {severity_emoji} {failure.scenario_name}")

        # Show what the attack does
        st.markdown(f"**Attack:** {failure.attack_description}")

        # Run the scenario to show it produces 0 alerts
        ev_path = ROOT / "data" / f"{failure.scenario_id}.jsonl"
        if ev_path.exists():
            events = load_events(ev_path)
            alerts = _detection.run_all(events)
            c1, c2 = st.columns(2)
            with c1:
                st.markdown(f"**Events processed:** {len(events)}")
                st.markdown(f"**Alerts generated:** {len(alerts)}")
                if alerts:
                    for a in alerts:
                        st.markdown(f"- `{a.rule_id}` — {a.title}")
                else:
                    st.markdown("_**No alerts — attack went undetected ❌**_")

            with c2:
                st.markdown("**Why it was missed:**")
                st.markdown(failure.why_missed)

        st.markdown("**How to fix:**")
        st.markdown(failure.fix)

        st.markdown("**Analyst workaround:**")
        st.markdown(failure.analyst_workaround)

        st.markdown("---")

    st.markdown("#### Key Takeaway")
    st.markdown("""
    Detection rules have thresholds, and attackers adapt. A healthy SOC doesn't just
    respond to alerts — it actively hunts for what the rules miss. Every detection
    failure becomes a tuning opportunity: lower a threshold, add a new correlation,
    or onboard a new log source. The goal isn't perfect detection — it's
    **continuous improvement**.
    """)

# ── footer ──────────────────────────────────────────────────────────────────
st.markdown("---")
st.caption("SOC Toolkit — Built with Python, Streamlit, Plotly. "
           "Detection → Triage → Investigation → Containment → Reporting")
