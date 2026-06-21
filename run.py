#!/usr/bin/env python3
"""SOC Toolkit CLI — the analyst's console.

Examples
--------
    python3 run.py --list
    python3 run.py --all
    python3 run.py --scenario brute_force --report
    python3 run.py --all --json out/incidents.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Allow running as `python3 run.py` from the project root.
sys.path.insert(0, str(Path(__file__).parent))

from soc import pipeline, reporting  # noqa: E402

DATA_DIR = Path(__file__).parent / "data"

SCENARIOS = {
    "brute_force": "Password spray vs Entra ID -> successful login (T1110)",
    "phishing": "Phishing email delivered + link clicked (T1566)",
    "malware": "EDR malware detection + C2 beaconing (T1059/T1071)",
    "lateral_movement": "Remote logons + service installs across hosts (T1021)",
}


def _run_scenario(name: str, show_report: bool) -> list[dict]:
    path = DATA_DIR / f"{name}.jsonl"
    if not path.exists():
        print(f"!! no data file for scenario '{name}' ({path})")
        return []
    queue, incidents = pipeline.run_file(path)

    print(f"\n############ SCENARIO: {name} ############")
    print(f"# {SCENARIOS.get(name, '')}")
    print(reporting.render_queue(queue))

    if show_report:
        for inc in incidents:
            print("\n" + reporting.render(inc))

    return [reporting.to_dict(i) for i in incidents]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="SOC Toolkit — Detection, triage & response demo.")
    p.add_argument("--scenario", choices=sorted(SCENARIOS),
                   help="run a single scenario")
    p.add_argument("--all", action="store_true", help="run every scenario")
    p.add_argument("--list", action="store_true", help="list scenarios and exit")
    p.add_argument("--report", action="store_true",
                   help="print full incident reports (not just the queue)")
    p.add_argument("--json", metavar="PATH",
                   help="write all incident records to a JSON file")
    args = p.parse_args(argv)

    if args.list or (not args.all and not args.scenario):
        print("Available scenarios:")
        for name, desc in SCENARIOS.items():
            print(f"  {name:18} {desc}")
        if args.list:
            return 0
        print("\nRun with --all or --scenario <name>. Add --report for detail.")
        return 0

    records: list[dict] = []
    targets = sorted(SCENARIOS) if args.all else [args.scenario]
    for name in targets:
        records.extend(_run_scenario(name, args.report))

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(records, indent=2), encoding="utf-8")
        print(f"\n[+] wrote {len(records)} incident record(s) to {out}")

    # Exit non-zero if any HIGH/CRITICAL incident remains un-contained —
    # the kind of signal a CI gate or shift-handover check would use.
    open_high = [r for r in records
                 if r["severity"] in {"High", "Critical"}
                 and r["status"] not in {"Contained", "Closed"}]
    if open_high:
        print(f"\n[!] {len(open_high)} high/critical incident(s) need attention.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
