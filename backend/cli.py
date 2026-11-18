"""
Command-line scan for CI and scripts (plan 9.3): python -m backend scan --target URL --source DIR --fail-on high

Same orchestrator and same consent gate (check_scan_allowed) as the UI. Exit codes:
0 = scan finished, nothing at or above --fail-on
1 = a finding at or above --fail-on
2 = the scan failed, was refused or cancelled, or a tool was missing or failed (--allow-missing ignores that last case)
"""
import argparse
import asyncio
import json
import sys
from typing import Callable, List, Optional

from scanners.auth_gate import AuthorizationError, check_scan_allowed
from scanners.data_types import Severity
from scanners.events import ScanContext
from scanners.scan_config import PROFILES, ScanConfig

LEVELS = [s.value.lower() for s in Severity]        # critical, high, medium, low, info (worst first)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m backend scan", description="Run a scan without the UI.")
    p.add_argument("--target", default="", help="web target (http or https URL)")
    p.add_argument("--source", default="", help="source folder")
    p.add_argument("--profile", default="quick", choices=list(PROFILES))
    p.add_argument("--fail-on", default="high", choices=LEVELS + ["none"], help="exit 1 at or above this severity (default: high)")
    p.add_argument("--sarif", default="", help="write findings to this SARIF file")
    p.add_argument("--authorized", action="store_true", help="you own the target or have written permission to test it (needed for active scans of a non-local target)")
    p.add_argument("--scope", action="append", default=[], help="allowed host, e.g. example.com or *.example.com (repeatable)")
    p.add_argument("--allow-missing", action="store_true", help="a missing or failed tool does not make the exit code 2")
    return p


def run_scan(config: ScanConfig):
    """Run one scan. Returns (state, findings, tool statuses); state is complete | cancelled."""
    from scanners.orchestrator import SecurityAgentOrchestrator

    def show(ev):
        if ev.type in ("phase_started", "error", "cancelled"):
            print(f"[{ev.type}] {ev.message}", file=sys.stderr, flush=True)
    ctx = ScanContext(on_event=show)
    orch = SecurityAgentOrchestrator(config=config)
    try:
        findings = asyncio.run(orch.run_full_scan(ctx))
    except KeyboardInterrupt:       # Ctrl+C: kill the tool processes, report nothing half-done
        ctx.cancel.cancel()
        return "cancelled", [], list(ctx.tool_statuses.values())
    return ("cancelled" if getattr(orch, "cancelled", False) else "complete"), findings, list(ctx.tool_statuses.values())


def main(argv: List[str], scan: Optional[Callable] = None) -> int:
    a = build_parser().parse_args(argv)
    try:
        config = ScanConfig(target_url=a.target, source_path=a.source, profile=a.profile, authorized=a.authorized, scope=a.scope)
        check_scan_allowed(config)      # refuse before any tool starts, with the UI's own message
    except (AuthorizationError, ValueError) as e:
        print(f"Refused: {e}", file=sys.stderr)
        return 2
    try:
        state, findings, tools = (scan or run_scan)(config)
    except Exception as e:
        print(f"Scan failed: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    if state != "complete":
        print(f"Scan {state}.", file=sys.stderr)
        return 2
    if a.sarif:
        from scanners.report_export import to_sarif
        with open(a.sarif, "w", encoding="utf-8") as f:
            json.dump(to_sarif(findings), f, indent=2)
    counts = {lv: sum(1 for x in findings if x.severity.value.lower() == lv) for lv in LEVELS}
    print("Findings: " + ", ".join(f"{n} {lv}" for lv, n in counts.items()))
    bad = [t["tool"] for t in tools if t.get("status") in ("missing", "failed", "timeout")]
    if bad and not a.allow_missing:
        print(f"Not every tool ran ({', '.join(bad)}): the result may be incomplete. Install them, or pass --allow-missing.", file=sys.stderr)
        return 2
    if a.fail_on != "none" and any(counts[lv] for lv in LEVELS[:LEVELS.index(a.fail_on) + 1]):
        return 1
    return 0
