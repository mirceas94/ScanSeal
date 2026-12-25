r"""
Command-line scan for CI and scripts:
  PowerShell (installed): & "$env:LOCALAPPDATA\Programs\ScanSeal\scanseal-cli.exe" scan --target URL --source DIR --fail-on high
  PowerShell (in folder): .\scanseal-cli.exe scan --target URL --source DIR --fail-on high
  From source checkout:   python -m backend scan --target URL --source DIR --fail-on high

Same orchestrator and same consent gate (check_scan_allowed) as the UI. Exit codes:
0 = scan finished, nothing at or above --fail-on
1 = a finding at or above --fail-on (post-suppression unless --ignore-suppressions)
2 = the scan failed, was refused, locked, or cancelled, or a tool was missing or failed (--allow-missing ignores that last case)
"""
import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Callable, Dict, List, Optional

from backend import APP_VERSION, enrich
from backend.scan_lock import ScanLock, ScanLockBusy
from backend.settings_store import DEFAULT_SETTINGS_PATH, SettingsStore
from scanners.auth_gate import AuthorizationError, check_scan_allowed
from scanners.config_file import ConfigFileError, apply_repo_config, discover_config, load_config_file
from scanners.data_types import Severity
from scanners.events import ScanContext
from scanners.history import DEFAULT_DB, ScanHistory
from scanners.redact import scrub, scrub_finding
from scanners.scan_config import PROFILES, AuthConfig, ScanConfig

LEVELS = [s.value.lower() for s in Severity]        # critical, high, medium, low, info (worst first)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="scanseal-cli scan",
        description="Run a scan without the UI.",
        epilog=(
            "PowerShell note: ScanSeal does not add itself to PATH. From your project folder run "
            '& "$env:LOCALAPPDATA\\Programs\\ScanSeal\\scanseal-cli.exe" scan --source . --fail-on high '
            "(or .\\scanseal-cli.exe when inside the ScanSeal folder)."
        ),
    )
    p.add_argument("--version", action="version", version=f"ScanSeal {APP_VERSION}")
    p.add_argument("--target", default="", help="web target (http or https URL)")
    p.add_argument("--source", default="", help="source folder")
    p.add_argument("--repo", default="", help="public GitHub repository URL (https://github.com/owner/repo)")
    p.add_argument("--shallow", action="store_true", help="repo only: latest commit only (faster, skips git history)")
    p.add_argument("--api-spec", default="", help="OpenAPI definition (URL on target host, or local .json/.yaml file)")
    p.add_argument("--graphql-url", default="", help="GraphQL endpoint URL on target host")
    p.add_argument("--licenses", action="store_true", default=None, help="include Trivy dependency license notes")
    p.add_argument("--profile", default=None, choices=list(PROFILES), help="scan profile (default: quick)")
    p.add_argument("--enable", action="append", default=[], metavar="TOOL", help="enable a scanner tool (repeatable)")
    p.add_argument("--disable", action="append", default=[], metavar="TOOL", help="disable a scanner tool (repeatable)")
    p.add_argument("--auth-header-env", default="", metavar="ENV_VAR",
                   help="environment variable holding an auth header ('Name: value'); never pass secrets on argv")
    p.add_argument("--fail-on", default=None, choices=LEVELS + ["none"],
                   help="exit 1 at or above this severity (default: high)")
    p.add_argument("--config", default="", metavar="PATH",
                   help="path to a .scanseal.toml config file (default: auto-load from --source or cloned --repo)")
    p.add_argument("--no-config", action="store_true",
                   help="do not load any repo-local .scanseal.toml file")
    p.add_argument("--sarif", default="", help="write findings to this SARIF 2.1.0 file")
    p.add_argument("--json", dest="json_out", default="", help="write findings to this JSON file")
    p.add_argument("--html", default="", help="write self-contained HTML report to this file")
    p.add_argument("--pdf", default="", help="write PDF report to this file")
    p.add_argument("--sbom", default="", help="write CycloneDX JSON SBOM to this file (requires --source or --repo)")
    p.add_argument("--authorized", action="store_true",
                   help="you own the target or have written permission to test it (needed for active scans of a non-local target)")
    p.add_argument("--scope", action="append", default=[],
                   help="allowed host, e.g. example.com or *.example.com (repeatable)")
    p.add_argument("--allow-missing", action="store_true", help="a missing or failed tool does not make the exit code 2")
    p.add_argument("--ignore-suppressions", action="store_true",
                   help="do not apply active false-positive / accepted-risk suppressions from history.db")
    p.add_argument("--no-history", action="store_true",
                   help="do not record this scan in ~/.scanseal/history.db")
    p.add_argument("--refresh-enrichment", action="store_true",
                   help="download latest EPSS/KEV enrichment feeds before exporting reports")
    return p


def run_scan(config: ScanConfig, *, record_history: bool = True, history_db=None,
             sbom_path: Optional[str] = None, auto_repo_config: bool = False,
             explicit_overrides: Optional[dict] = None, repo_cfg_out: Optional[list] = None,
             excluded_count_out: Optional[list] = None):
    """Run one scan. Returns (state, findings, tool statuses); state is complete | cancelled."""
    from scanners.orchestrator import SecurityAgentOrchestrator

    secrets = config.auth.secrets()

    def show(ev):
        if ev.type in ("phase_started", "error", "cancelled"):
            msg = scrub(ev.message or "", secrets)
            print(f"[{ev.type}] {msg}", file=sys.stderr, flush=True)

    ctx = ScanContext(on_event=show)
    orch = SecurityAgentOrchestrator(
        config=config,
        history_db=history_db,
        record_history=record_history,
        auto_repo_config=auto_repo_config,
        explicit_overrides=explicit_overrides,
    )
    try:
        findings = asyncio.run(orch.run_full_scan(ctx, sbom_path=sbom_path or None))
    except KeyboardInterrupt:       # Ctrl+C: kill the tool processes, report nothing half-done
        ctx.cancel.cancel()
        if excluded_count_out is not None:
            excluded_count_out.append(int(getattr(orch, "_excluded_count", 0) or 0))
        return "cancelled", [], list(ctx.tool_statuses.values())
    if repo_cfg_out is not None and orch.loaded_repo_config is not None:
        repo_cfg_out.append(orch.loaded_repo_config)
    if excluded_count_out is not None:
        excluded_count_out.append(int(getattr(orch, "_excluded_count", 0) or 0))
    return ("cancelled" if getattr(orch, "cancelled", False) else "complete"), findings, list(ctx.tool_statuses.values())


def _merge_tool_overrides(enable: List[str], disable: List[str]) -> Dict[str, bool]:
    overlap = set(enable) & set(disable)
    if overlap:
        raise ValueError(f"Tool(s) passed to both --enable and --disable: {', '.join(sorted(overlap))}")
    tools: Dict[str, bool] = {}
    for name in enable:
        tools[name] = True
    for name in disable:
        tools[name] = False
    return tools


def main(argv: List[str], scan: Optional[Callable] = None, *,
         history_db=None, enrich_db=None, lock_name: Optional[str] = None, settings_path=None) -> int:
    a = build_parser().parse_args(argv)
    auth = AuthConfig()
    if a.auth_header_env:
        header_val = (os.environ.get(a.auth_header_env) or "").strip()
        if not header_val:
            print(f"Refused: environment variable '{a.auth_header_env}' is not set or is empty.", file=sys.stderr)
            return 2
        auth = AuthConfig(header=header_val)
    secrets = auth.secrets()

    if a.sbom and not (a.source or a.repo):
        print("Refused: --sbom requires --source or --repo.", file=sys.stderr)
        return 2
    if a.config and a.no_config:
        print("Refused: pass --config or --no-config, not both.", file=sys.stderr)
        return 2

    explicit_fields = set()
    if a.profile is not None:
        explicit_fields.add("profile")
    if a.fail_on is not None:
        explicit_fields.add("fail_on")
    if a.licenses is not None:
        explicit_fields.add("licenses")
    if a.scope:
        explicit_fields.add("scope")

    user_settings = None
    if settings_path is not None or DEFAULT_SETTINGS_PATH.is_file():
        try:
            user_settings = SettingsStore(settings_path).load()
        except Exception:
            user_settings = None

    repo_cfg = None
    try:
        tools_override = _merge_tool_overrides(a.enable, a.disable)
        if not a.no_config:
            if a.config:
                repo_cfg = load_config_file(a.config)
            elif a.source:
                repo_cfg = discover_config(a.source)
        config = ScanConfig(
            target_url=a.target,
            source_path=a.source,
            repo_url=a.repo,
            shallow=a.shallow,
            api_spec=a.api_spec,
            graphql_url=a.graphql_url,
            licenses=bool(a.licenses),
            profile=a.profile or "quick",
            authorized=a.authorized,
            scope=list(a.scope),
            tools=tools_override,
            auth=auth,
            exclude_paths=list(user_settings.get("exclude_paths") or []) if user_settings else [],
            timeout_multiplier=user_settings.get("timeout_multiplier") if user_settings else None,
            tool_timeouts=dict(user_settings.get("tool_timeouts") or {}) if user_settings else {},
        )
        if repo_cfg is not None:
            apply_repo_config(config, repo_cfg, explicit_fields=explicit_fields, explicit_tools=tools_override)
        check_scan_allowed(config)      # refuse before any tool starts, with the UI's own message
    except (AuthorizationError, ConfigFileError, ValueError) as e:
        print(f"Refused: {scrub(str(e), secrets)}", file=sys.stderr)
        return 2

    lock = ScanLock(name=lock_name)
    try:
        lock.acquire()
    except ScanLockBusy as e:
        print(f"Busy: {e}", file=sys.stderr)
        return 2

    cloned_repo_cfgs: list = []
    excluded_counts: list = []
    try:
        if scan is not None:
            state, findings, tools = scan(config)
        else:
            state, findings, tools = run_scan(
                config,
                record_history=not a.no_history,
                history_db=history_db,
                sbom_path=a.sbom or None,
                auto_repo_config=bool(a.repo and not a.no_config and not a.config),
                explicit_overrides={"fields": explicit_fields, "tools": tools_override},
                repo_cfg_out=cloned_repo_cfgs,
                excluded_count_out=excluded_counts,
            )
    except Exception as e:
        print(f"Scan failed: {type(e).__name__}: {scrub(str(e), secrets)}", file=sys.stderr)
        return 2
    finally:
        lock.release()

    excluded_count = excluded_counts[0] if excluded_counts else 0
    if cloned_repo_cfgs:
        repo_cfg = cloned_repo_cfgs[0]
    fail_on = a.fail_on or (repo_cfg.fail_on if repo_cfg and repo_cfg.fail_on else "high")

    if state != "complete":
        print(f"Scan {state}.", file=sys.stderr)
        return 2

    # Defense-in-depth scrubbing of findings & tool statuses
    for f in findings:
        scrub_finding(f, secrets)
    safe_tools = [
        {**t, "detail": scrub(str(t.get("detail") or ""), secrets)} if isinstance(t, dict) else t
        for t in tools
    ]

    # Apply active suppressions from ScanHistory (without creating history.db when absent)
    finding_dicts = [f.to_dict() for f in findings]
    active_suppressions: dict = {}
    db_path = Path(history_db) if history_db else DEFAULT_DB
    if not a.ignore_suppressions and db_path.is_file():
        try:
            active_suppressions = ScanHistory(db_path).match_suppressions(
                finding_dicts, config.target_url, config.repo_url or config.source_path
            )
        except Exception:
            active_suppressions = {}

    visible_findings = []
    suppressed_dicts = []
    for f, d in zip(findings, finding_dicts):
        sup = active_suppressions.get(f.id) if f.id else None
        if sup is not None:
            d = {**d, "suppressed": sup}
            suppressed_dicts.append(d)
        else:
            visible_findings.append(f)

    # Local cached EPSS/KEV enrichment (offline-safe unless --refresh-enrichment is explicit)
    if a.refresh_enrichment:
        try:
            enrich.refresh(db=enrich_db)
        except Exception as e:
            print(f"Warning: enrichment refresh failed: {e}", file=sys.stderr)

    visible_dicts = [f.to_dict() for f in visible_findings]
    enrichment = enrich.apply(visible_dicts, db=enrich_db)
    for f, d in zip(visible_findings, visible_dicts):
        if "epss" in d:
            f.epss = d["epss"]
            f.epss_percentile = d.get("epss_percentile")
        if d.get("known_exploited"):
            f.known_exploited = True
            f.kev_added = d.get("kev_added")

    target_label = config.target_url or config.repo_url or config.source_path

    try:
        if a.sarif:
            from scanners.report_export import to_sarif
            with open(a.sarif, "w", encoding="utf-8") as fh:
                json.dump(to_sarif(visible_findings), fh, indent=2, ensure_ascii=False)
        if a.json_out:
            payload = {
                "scan": {
                    "target_url": config.target_url,
                    "source_path": config.repo_url or config.source_path,
                    "profile": config.profile,
                    "tools": safe_tools,
                    "enrichment": enrichment,
                    "exclude_paths": list(config.exclude_paths),
                    "excluded_count": excluded_count,
                },
                "findings": visible_dicts,
                "suppressed": suppressed_dicts,
            }
            with open(a.json_out, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, ensure_ascii=False)
        if a.html:
            from scanners.report_html import render_html
            html = render_html(
                visible_dicts, target_label, safe_tools,
                suppressed=len(suppressed_dicts), enrichment=enrichment,
                exclude_paths=config.exclude_paths, excluded_count=excluded_count,
            )
            with open(a.html, "w", encoding="utf-8") as fh:
                fh.write(html)
        if a.pdf:
            from scanners.report_pdf import write_pdf
            write_pdf(visible_dicts, a.pdf, target_label, safe_tools, enrichment=enrichment,
                      exclude_paths=config.exclude_paths, excluded_count=excluded_count)
        if a.sbom and scan is not None and not os.path.isfile(a.sbom):
            from scanners.sbom import write_sbom
            if config.source_path and os.path.isdir(config.source_path):
                write_sbom(config.source_path, a.sbom)
    except Exception as e:
        print(f"Export failed: {scrub(str(e), secrets)}", file=sys.stderr)
        return 2

    counts = {lv: sum(1 for x in visible_findings if x.severity.value.lower() == lv) for lv in LEVELS}
    sup_note = f" ({len(suppressed_dicts)} suppressed)" if suppressed_dicts else ""
    print("Findings: " + ", ".join(f"{n} {lv}" for lv, n in counts.items()) + sup_note)
    bad = [t["tool"] for t in safe_tools if t.get("status") in ("missing", "failed", "timeout")]
    if bad and not a.allow_missing:
        print(f"Not every tool ran ({', '.join(bad)}): the result may be incomplete. Install them, or pass --allow-missing.", file=sys.stderr)
        return 2
    if fail_on != "none" and any(counts[lv] for lv in LEVELS[:LEVELS.index(fail_on) + 1]):
        return 1
    return 0
