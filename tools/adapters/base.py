"""
ToolAdapter base
================

An adapter wraps one external tool from tools/registry.py for one scan phase.
Subclasses only describe the tool:

    @register
    class BanditAdapter(ToolAdapter):
        name = "bandit"                      # registry key (phase, active flag, install hint come from there)
        ok_codes = (0, 1)                    # bandit exits 1 when it finds issues
        def build_cmd(self, exe, target, workdir): return [exe, "-r", target, "-f", "json", "-q"]
        def parse(self, result, workdir): return [self.finding(...) for ...]

The base does everything else, the same way for every tool:
- resolves the binary through the registry (with the same-name identity check);
- refuses unsafe arguments for .bat/.cmd wrappers (cmd.exe would interpret & | < > ...);
- runs it with arun_cmd (cancel kills the process tree; timeout), in a temp workdir;
- reports progress on the tool's own slice of the phase bar;
- ends every run with one tool_status event: ok | failed | timeout | missing | skipped, so a broken
  tool never looks like "0 findings";
- builds Findings with canonical location formats that scanners/normalize.py keys on.
"""

import logging
import os
import re
import subprocess
import tempfile
import time
from typing import Iterable, List, Optional, Sequence, Tuple

from backend.settings_store import effective_timeout
from scanners.data_types import Finding, Severity
from scanners.events import arun_cmd, child_env, ticking
from scanners.redact import scrub, scrub_finding
from tools.binpath import launch
from tools.registry import BY_NAME, ToolSpec, resolve

_SEVERITY = {
    "critical": Severity.CRITICAL, "high": Severity.HIGH, "error": Severity.HIGH,
    "medium": Severity.MEDIUM, "moderate": Severity.MEDIUM, "warning": Severity.MEDIUM,
    "low": Severity.LOW, "note": Severity.LOW,
    "info": Severity.INFO, "informational": Severity.INFO, "unknown": Severity.INFO, "negligible": Severity.INFO,
}
# cmd.exe metacharacters: list2cmdline does not quote these, so a .bat/.cmd wrapper would run them
_CMD_META = re.compile(r'[&|<>^%"!\r\n]')
# Flags whose following value may carry an inline auth header/cookie; masked as defense-in-depth in logs
_SENSITIVE_FLAGS = {"-h", "--header", "--headers", "--cookie", "-b", "--auth", "--authorization"}


def format_cmd_for_log(cmd: Sequence[str], workdir: str = "", secrets: Sequence[str] = ()) -> str:
    """Format a subprocess command for the live Engine log: basename-only binary, <workdir> placeholder,
    and every auth header/secret scrubbed so credentials and temp paths never appear in the log."""
    if not cmd:
        return ""
    parts: List[str] = []
    wd_norm = os.path.normpath(workdir) if workdir else ""
    mask_next = False
    for idx, raw in enumerate(cmd):
        arg = str(raw)
        if idx == 0:
            arg = os.path.basename(arg) or arg
        elif idx == 1 and parts[0].lower() in ("python", "python.exe", "python3", "python3.exe") and os.path.sep in arg:
            arg = os.path.basename(arg) or arg
        else:
            if wd_norm:
                norm_arg = os.path.normpath(arg)
                if norm_arg == wd_norm:
                    arg = "<workdir>"
                elif norm_arg.startswith(wd_norm + os.path.sep):
                    arg = "<workdir>" + norm_arg[len(wd_norm):]
                elif workdir in arg:
                    arg = arg.replace(workdir, "<workdir>")
            if mask_next:
                mask_next = False
                if not arg.startswith("<workdir>") and (":" in arg or "=" in arg):
                    arg = "***"
            elif arg.lower() in _SENSITIVE_FLAGS:
                mask_next = True
        if " " in arg and not (arg.startswith('"') and arg.endswith('"')):
            arg = f'"{arg}"'
        parts.append(arg)
    return scrub(" ".join(parts), secrets)


def severity_from(value, default: Severity = Severity.MEDIUM) -> Severity:
    return _SEVERITY.get(str(value or "").strip().lower(), default)


class ToolError(Exception):
    """The tool could not be run safely or its output could not be used."""


class ToolAdapter:
    name: str = ""                       # registry key
    ok_codes: Sequence[int] = (0,)       # exit codes that mean "ran fine" (many tools exit 1 on findings)
    timeout: float = 600
    weight: float = 1.0                  # share of the phase progress bar relative to other tools
    cwd: Optional[str] = None            # working dir for the process (set in build_cmd if the tool needs it)
    env: Optional[dict] = None           # extra environment variables for the process (on top of child_env())
    default_on: bool = True              # False = only runs when switched on in ScanConfig.tools
    min_profile: str = "quick"           # lowest profile where this adapter runs by default ("quick" | "standard" | "deep")
    uses_header_auth: bool = False       # True = adapter propagates ScanConfig.auth.header (origin-scoped)

    def __init__(self, config=None, ctx=None):
        self.config = config             # ScanConfig: profile/scope drive tool settings (templates, wordlists, levels)
        self.ctx = ctx                   # ScanContext or ScopedContext (set by the orchestrator)
        self.status: dict = {}

    # --- auth helpers -----------------------------------------------------
    def _auth_header(self) -> str:
        auth = getattr(self.config, "auth", None)
        return (getattr(auth, "header", "") or "").strip() if auth is not None else ""

    def _auth_header_pair(self) -> Optional[Tuple[str, str]]:
        raw = self._auth_header()
        if ":" not in raw:
            return None
        name, val = raw.split(":", 1)
        name, val = name.strip(), val.strip()
        return (name, val) if name and val else None

    def _auth_logout_regex(self) -> str:
        auth = getattr(self.config, "auth", None)
        return (getattr(auth, "logout_regex", "") or "").strip() if auth is not None else ""

    def _auth_secrets(self) -> List[str]:
        auth = getattr(self.config, "auth", None)
        if auth is not None and hasattr(auth, "secrets"):
            return [s for s in auth.secrets() if s]
        return []

    # --- to implement -----------------------------------------------------
    def build_cmd(self, exe: str, target: str, workdir: str) -> List[str]:
        raise NotImplementedError

    def parse(self, result: subprocess.CompletedProcess, workdir: str) -> List[Finding]:
        raise NotImplementedError

    def applies(self, target: str) -> bool:
        """False = skip quietly (e.g. a TLS tool on an http:// target); status becomes 'skipped'."""
        return True

    def effective_timeout(self) -> int:
        """Timeout in seconds after user multipliers/overrides and the 90 s floor/7200 s cap."""
        return effective_timeout(self.config, self.name, self.timeout)

    # --- registry-backed facts -------------------------------------------
    @property
    def spec(self) -> ToolSpec:
        return BY_NAME[self.name]

    @property
    def phase(self) -> str:
        return self.spec.phase

    def enabled(self, config) -> bool:
        if not (config.phase_enabled(self.phase) and config.tool_enabled(self.name)):
            return False
        tools = getattr(config, "tools", None) or {}
        if self.name in tools:
            return bool(tools[self.name])
        if not self.default_on:
            return False
        from scanners.scan_config import PROFILE_RANK
        prof = getattr(config, "profile", "standard")
        return PROFILE_RANK.get(prof, 1) >= PROFILE_RANK.get(self.min_profile, 0)

    # --- run ----------------------------------------------------------------
    async def run(self, target: str) -> List[Finding]:
        """Run the tool on target; always sets self.status and emits one tool_status event.
        ScanCancelled propagates; every other problem becomes a non-ok status."""
        if not self.applies(target):
            return self._done("skipped", 0, "not applicable to this target")
        exe = resolve(self.spec)
        if not exe:
            return self._done("missing", 0, f"{self.spec.title} is not installed")
        self._progress(0, f"{self.spec.title}: starting")
        secrets = self._auth_secrets()
        eff_t = self.effective_timeout()
        t0 = time.monotonic()
        with tempfile.TemporaryDirectory(prefix=f"sa-{self.name}-", ignore_cleanup_errors=True) as wd:
            try:
                cmd = self.build_cmd(exe, target, wd)
                self._check_args(exe, cmd)
                cmd = launch(cmd[0]) + cmd[1:]      # a venv's checkov.cmd: run its script with the venv's python
                if self.ctx:
                    safe_cmd = format_cmd_for_log(cmd, wd, secrets)
                    self._log(f"Running {self.spec.title} (timeout {eff_t}s): {safe_cmd}")
                # env only when the adapter sets some: it is added to child_env(), which keeps the git hardening
                extra = {"env": {**child_env(), **self.env}} if self.env else {}
                async with ticking(self.ctx, self.name, eff_t):
                    result = await arun_cmd(cmd, self.ctx, timeout=eff_t, cwd=self.cwd, **extra)
            except subprocess.TimeoutExpired:
                # tools that write an output file as they go leave results behind: keep them (never pass raw cmd)
                try:
                    partial = self.parse(subprocess.CompletedProcess([], -1, "", ""), wd)
                except Exception:
                    partial = []
                for f in partial:
                    scrub_finding(f, secrets)
                self._done("timeout", len(partial), f"stopped after {eff_t} s"
                           + (" (partial results kept)" if partial else ""))
                return partial
            except FileNotFoundError as e:
                return self._done("missing", 0, scrub(str(e), secrets))
            except ToolError as e:
                return self._done("failed", 0, scrub(str(e), secrets))
            elapsed = time.monotonic() - t0
            if result.returncode not in self.ok_codes:
                tail = scrub((result.stderr or result.stdout or "").strip()[-400:], secrets)
                return self._done("failed", 0, f"exit code {result.returncode} after {elapsed:.1f}s: {tail}")
            try:
                findings = self.parse(result, wd)
            except ToolError as e:
                return self._done("failed", 0, scrub(str(e), secrets))
            except Exception as e:  # unknown/broken output format
                logging.exception(f"{self.name}: could not parse output")
                return self._done("failed", 0, f"could not parse output: {scrub(str(e), secrets)}")
        for f in findings:
            scrub_finding(f, secrets)
        self._progress(100, f"{self.spec.title}: {len(findings)} findings")
        auth = getattr(self.config, "auth", None)
        detail = ""
        if self.phase in ("network", "dast") and auth is not None and auth.enabled:
            if auth.header and self.uses_header_auth:
                detail = ""
            elif auth.login_url and not auth.header:
                detail = "ran without form login (only ZAP submits login forms)"
            elif not self.uses_header_auth:
                detail = "ran without the scan's login (not applicable to this check)"
        if self.ctx:
            note = f" ({detail})" if detail else ""
            self._log(
                f"Finished in {elapsed:.1f}s (exit {result.returncode}) — {len(findings)} finding(s){note}"
            )
        self._done("ok", len(findings), detail)
        return findings

    def _check_args(self, exe: str, cmd: List[str]) -> None:
        if exe.lower().endswith((".bat", ".cmd")):
            bad = [a for a in cmd[1:] if _CMD_META.search(str(a))]
            if bad:
                safe = scrub(repr(bad[0]), self._auth_secrets())
                raise ToolError(f"refusing to pass {safe} to {exe}: cmd.exe would interpret it")

    def _progress(self, pct: float, message: str) -> None:
        if self.ctx:
            self.ctx.progress(pct, message, tool=self.name)

    def _log(self, message: str) -> None:
        if self.ctx and hasattr(self.ctx, "log"):
            self.ctx.log(message, tool=self.name)

    def _done(self, status: str, count: int, detail: str = "") -> List[Finding]:
        detail = scrub(detail, self._auth_secrets())
        self.status = {"tool": self.name, "status": status, "findings": count, "detail": detail}
        if status == "skipped":
            logging.info(f"{self.name}: {status} {detail}")
        elif status != "ok":
            logging.warning(f"{self.name}: {status} {detail}")
        if self.ctx:
            self.ctx.emit("tool_status", tool=self.name, message=status, data=dict(self.status))
        return []

    # --- findings -----------------------------------------------------------
    def finding(self, title: str, severity: Severity, *, description: str = "",
                file: Optional[str] = None, line: Optional[int] = None,
                url: Optional[str] = None, param: Optional[str] = None,
                package: Optional[str] = None, version: Optional[str] = None, manifest: str = "",
                vuln_ids: Iterable[str] = (), cwe: Iterable = (), cvss: Optional[float] = None,
                evidence: str = "", remediation: str = "", references: Iterable[str] = (),
                rule_id: Optional[str] = None) -> Finding:
        """Build a Finding whose location format matches what normalize.py keys on:
        code -> 'path:line', web -> 'url (param: x)', dependency -> 'manifest -> pkg@version'."""
        vuln_ids = [v for v in vuln_ids if v]
        if package:
            loc = f"{manifest} -> {package}@{version or ''}".strip()
            vid = next((v for v in vuln_ids if v.upper().startswith("CVE-")), vuln_ids[0] if vuln_ids else "")
            title = f"Vulnerable dependency: {package} ({vid})" if vid else f"Vulnerable dependency: {package}"
        elif url:
            loc = url + (f" (param: {param})" if param else "")
        elif file:
            loc = f"{file}:{line}" if line else file
        else:
            loc = ""
        cwes = []
        for c in cwe:
            m = re.search(r"\d+", str(c))
            if m and int(m.group()) > 0:
                cwes.append(f"CWE-{int(m.group())}")
        return Finding(
            id=(vuln_ids[0] if package and vuln_ids else ""), severity=severity, title=title, type=title,
            description=description or title, remediation=remediation or None, evidence=evidence or None,
            location=loc, file_path=file, line_number=line, endpoint=url,
            scanner_name=self.phase, rule_id=rule_id, tool_source=[self.name],
            references=list(references), cve_ids=[v for v in vuln_ids if v.upper().startswith("CVE-")],
            cwe_ids=cwes, cvss_score=cvss,
        )


class MultiJobAdapter(ToolAdapter):
    """A tool that takes one input per command (a manifest, a skill folder): run() runs each job through the base run() and
    reports ONE tool_status. Subclasses give jobs(), set the command from self._job in build_cmd(), and count items that could not
    be checked in self._errored while parsing. A job whose status is not ok makes the whole run not ok; findings are kept."""
    none_found = "nothing to scan"       # detail of the "skipped" status when jobs() is empty
    item = "item"                        # what an error count is about, for the "failed" detail
    _job = None
    _quiet = False
    _errored = 0
    _error_detail = ""

    def jobs(self, target: str) -> list:
        raise NotImplementedError

    def retry(self, status: dict) -> bool:
        """True = run this job once more (a known flaky failure)."""
        return False

    def _done(self, status, count, detail=""):
        if not self._quiet:              # only the last report goes out
            return super()._done(status, count, detail)
        self.status = {"tool": self.name, "status": status, "findings": count, "detail": detail}
        return []

    async def run(self, target):
        jobs = self.jobs(target)
        if not jobs:
            return self._done("skipped", 0, self.none_found)
        if self.ctx:
            self._log(f"Found {len(jobs)} {self.item}(s) to scan")
        found, worst = [], None
        self._quiet = True
        try:
            for idx, job in enumerate(jobs, 1):
                self._job, self._errored, self._error_detail = job, 0, ""
                if self.ctx and len(jobs) > 1:
                    self._log(f"Scanning {self.item} {idx}/{len(jobs)}")
                got = await super().run(target)
                if self.status["status"] == "failed" and self.retry(self.status):
                    if self.ctx:
                        self._log(f"Retrying {self.item} {idx}/{len(jobs)} after transient error")
                    self._errored, self._error_detail = 0, ""
                    got = await super().run(target)
                found += got
                st = dict(self.status)
                if st["status"] == "ok" and self._errored:       # an item that could not be checked is not a clean item
                    extra = f": {self._error_detail}" if self._error_detail else ""
                    st.update(status="failed", detail=f"{self._errored} {self.item}(s) could not be checked{extra}")
                if st["status"] != "ok" and worst is None:
                    worst = st
        finally:
            self._quiet = False
        self._done((worst or {}).get("status", "ok"), len(found), (worst or {}).get("detail", ""))
        return found
