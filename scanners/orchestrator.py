"""
Security Agent Orchestrator
===========================

Coordinates multi-phase security scanning across SAST, DAST, 
Dependency, and Network security testing tools.

This orchestrator manages:
- Parallel scan execution across multiple vulnerabilities types
- Job queue management and retry logic
- Consolidated vulnerability reporting
"""

import os
import json
import asyncio
import logging
import time
from pathlib import Path
from typing import List, Optional

# Try to import yaml, fall back to mock if not available
try:
    import yaml
except ImportError:
    class MockYaml:
        @staticmethod
        def safe_load(stream):
            return None
        @staticmethod
        def safe_dump(data, stream=None):
            return str(data)
    yaml = MockYaml()

# Import scanner modules - with fallbacks for missing modules
try:
    from scanners.sast_scanner import SASTScanner
except ImportError:
    class MockSASTScanner:
        def __init__(self):
            self.name = "Mock SAST Scanner"
            
        async def scan(self, target):
            return []
    SASTScanner = MockSASTScanner

try:
    from scanners.dast_scanner import DASTScanner
except ImportError:
    class MockDASTScanner:
        def __init__(self):
            self.name = "Mock DAST Scanner"
            
        async def scan(self, target):
            return []
    DASTScanner = MockDASTScanner

try:
    from scanners.dependency_scanner import DependencyScanner
except ImportError:
    class MockDependencyScanner:
        def __init__(self):
            self.name = "Mock Dependency Scanner"
            
        async def scan(self, target):
            return []
    DependencyScanner = MockDependencyScanner

try:
    from scanners.network_scanner import NetworkScanner
except ImportError:
    class MockNetworkScanner:
        def __init__(self):
            self.name = "Mock Network Scanner"
            
        async def scan(self, target):
            return []
    NetworkScanner = MockNetworkScanner


from backend.settings_store import effective_timeout
from scanners.data_types import Finding  # single shared definition
from scanners.events import ScanContext, ScanCancelled, tool_status
from scanners.exclude import is_excluded
from scanners.scan_config import ScanConfig
from scanners import repo
from scanners.auth_gate import check_scan_allowed
from scanners.normalize import FindingNormalizer
from scanners.history import ScanHistory
from scanners.redact import scrub, scrub_finding
from tools.adapters import adapters_for
from tools import registry as tool_registry


class SecurityAgentOrchestrator:
    """Main orchestrator for security scanning operations."""
    
    def __init__(self, target_url: str = "", output_dir: Path = None, source_path: str = "",
                 config: Optional[ScanConfig] = None, history_db=None, record_history: bool = True,
                 auto_repo_config: bool = False, explicit_overrides: Optional[dict] = None):
        # a ScanConfig, when given, wins over the loose arguments
        self.config = config or ScanConfig(target_url=target_url, source_path=source_path)
        self.target_url = self.config.target_url
        self.source_path = self.config.source_path
        self.output_dir = output_dir or Path(__file__).parent.parent / "output"
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.history_db = history_db  # None = ~/.scanseal/history.db
        self.record_history = record_history
        self.auto_repo_config = auto_repo_config
        self._explicit_overrides = explicit_overrides or {}
        self.loaded_repo_config = None
        self.scan_id = None           # row id of the current scan in the history DB
        self._excluded_count = 0      # findings dropped by exclude_paths in this scan
        
        self.scanners = {
            'sast': SASTScanner(),
            'dast': DASTScanner(),
            'dependency': DependencyScanner(),
            'network': NetworkScanner()
        }
        self.logger = logging.getLogger(__name__)
        
    async def run_comprehensive_scan(self, target: str) -> List[Finding]:
        """Run all security scanners in parallel."""
        try:
            # Run all scanners in parallel
            results = await asyncio.gather(
                *[scanner.scan(target) for scanner in self.scanners.values()],
                return_exceptions=True
            )
            
            # Consolidate findings
            findings = []
            for i, result in enumerate(results):
                if isinstance(result, Exception):
                    self.logger.error(f"Scanner {i} failed: {result}")
                    continue
                findings.extend(result)
                
            return findings
            
        except Exception as e:
            self.logger.error(f"Error in comprehensive scan: {e}")
            raise
    
    async def run_single_scan(self, scanner_type: str, target: str) -> List[Finding]:
        """Run a specific type of scan."""
        try:
            scanner = self.scanners.get(scanner_type)
            if not scanner:
                raise ValueError(f"Unknown scanner type: {scanner_type}")
            
            return await scanner.scan(target)
            
        except Exception as e:
            self.logger.error(f"Error in single scan {scanner_type}: {e}")
            raise
            
    # Relative effort of each phase; drives the overall progress bar.
    PHASES = {
        "network": ("Network Reconnaissance", "Security headers + Nmap service scan", 15),
        "sast": ("Static Code Analysis", "Semgrep + secret patterns + Gitleaks", 15),
        "dependency": ("Dependency Analysis", "Trivy vulnerabilities + secrets", 15),
        "dast": ("Dynamic Application Security Testing", "OWASP ZAP spider, passive and active scan", 55),
    }

    async def run_full_scan(self, ctx: Optional[ScanContext] = None, *, sbom_path: Optional[str] = None):
        """Run applicable phases sequentially, streaming progress through ctx.

        Web phases (network, DAST) need an http(s) target_url; source phases (SAST,
        dependency) need a source directory (source_path, else target_url).
        A failing phase is logged and skipped; cancel stops the scan and keeps partial results.
        A repository URL is cloned first and the clone is deleted when the scan ends, whatever the outcome.
        If `sbom_path` is provided, a CycloneDX SBOM is exported from the source directory before any
        temporary repository clone is removed.
        """
        ctx = ctx or ScanContext()
        self._sbom_path = sbom_path
        if not self.config.repo_url:
            try:
                return await self._scan(ctx)
            finally:
                self._sbom_path = None
        check_scan_allowed(self.config)         # canonical URL, git present, not combined with a source folder
        self.cancelled = False
        self._history_start()                   # recorded with the repository URL as its source, before the long clone
        folder = None
        try:
            folder = await asyncio.to_thread(repo.clone, self.config.repo_url, ctx, self.config.shallow)
            self.config.source_path = self.source_path = str(folder)
            if self.auto_repo_config:
                from scanners.config_file import apply_repo_config, discover_config
                repo_cfg = discover_config(str(folder))
                if repo_cfg is not None:
                    apply_repo_config(
                        self.config,
                        repo_cfg,
                        explicit_fields=self._explicit_overrides.get("fields"),
                        explicit_tools=self._explicit_overrides.get("tools"),
                    )
                    self.loaded_repo_config = repo_cfg
                    ctx.log("Loaded .scanseal.toml from cloned repository")
                    # Re-check authorization gate in case .scanseal.toml activated an active tool or changed profile/scope
                    orig_repo = self.config.repo_url
                    self.config.repo_url = ""
                    try:
                        check_scan_allowed(self.config)
                    finally:
                        self.config.repo_url = orig_repo
            return await self._scan(ctx, checked=True)
        except ScanCancelled:                   # cancelled while cloning (a cancel during the scan is handled inside _scan)
            self.cancelled = True
            self._history_finish([], "cancelled", ctx)
            ctx.emit("cancelled", message="Cancelled - 0 findings kept")
            return []
        except repo.RepoError as e:
            self._history_finish([], "failed", ctx)
            raise RuntimeError(str(e))
        except Exception:
            self._history_finish([], "failed", ctx)
            raise
        finally:
            self._sbom_path = None
            if folder:
                repo.remove_tree(folder)
                if not os.path.exists(folder):
                    ctx.log("Deleted cloned repository")
                else:
                    ctx.log("Could not fully delete cloned repository; leftover files will be removed on next startup")

    async def _scan(self, ctx: ScanContext, checked: bool = False):
        self.cancelled = False
        if self.target_url and not self.target_url.startswith(("http://", "https://")) \
                and not self.source_path and os.path.isdir(self.target_url):
            self.config.source_path = self.source_path = self.target_url  # legacy: folder passed as target
            self.config.target_url = self.target_url = ""
        if not checked:
            check_scan_allowed(self.config)  # refuses bad targets / unconfirmed active scans
        self.source_path = self.config.source_path  # absolute after validation
        source = self.source_path or self.target_url
        is_web = self.target_url.startswith(("http://", "https://"))
        is_dir = bool(source) and os.path.isdir(source)
        targets = {"network": self.target_url if is_web else None,
                   "sast": source if is_dir else None,
                   "dependency": source if is_dir else None,
                   "dast": self.target_url if is_web else None}
        todo = [k for k in self.PHASES if targets[k] and self.config.phase_enabled(k)]
        st = self.config.settings
        self.scanners["dast"].zap_depth = st["zap_depth"]
        self.scanners["dast"].zap_timeout = effective_timeout(self.config, "zap", st["zap_timeout"])
        self.scanners["dast"].zap_ajax_minutes = st["zap_ajax_minutes"]
        self.scanners["dast"].api_spec = self.config.api_spec
        self.scanners["dast"].graphql_url = self.config.graphql_url
        self.scanners["dast"].profile = self.config.profile
        self.scanners["dast"].zap_auth = self.config.auth
        self.scanners["network"].auth = self.config.auth
        self.scanners["network"].nmap_timeout = effective_timeout(self.config, "nmap", 300)
        self.scanners["dependency"].licenses = self.config.licenses
        self.scanners["sast"].exclude_paths = list(self.config.exclude_paths)
        self.scanners["dependency"].exclude_paths = list(self.config.exclude_paths)
        self.scanners["network"].use_nmap = self.config.tools.get("nmap", st["nmap"])  # explicit toggle wins
        self.scanners["dast"].use_zap = self.config.tools.get("zap", True)
        tool_registry.clear_cache()  # tools may have been installed since the last scan
        secrets = [s for s in self.config.auth.secrets() if s]
        scan_t0 = time.monotonic()
        target_parts = []
        if is_web:
            target_parts.append(f"web={scrub(self.target_url, secrets)}")
        if self.config.repo_url:
            target_parts.append(f"repo={self.config.repo_url}" + (" (shallow)" if self.config.shallow else ""))
        elif is_dir:
            target_parts.append(f"source={source}")
        if self.config.api_spec:
            target_parts.append(f"api_spec={scrub(self.config.api_spec, secrets)}")
        if self.config.graphql_url:
            target_parts.append(f"graphql={scrub(self.config.graphql_url, secrets)}")
        auth_desc = "none"
        if self.config.auth.enabled:
            auth_desc = "header auth (origin-scoped)" if self.config.auth.header else "form login (ZAP only)"
        scope_desc = f"; scope: {', '.join(self.config.scope)}" if self.config.scope else ""
        lic_desc = "; license notes: on" if self.config.licenses else ""
        excl_desc = (f"; exclude patterns: {', '.join(self.config.exclude_paths)}"
                     if self.config.exclude_paths else "")
        ctx.log(f"Target: {', '.join(target_parts) or 'none'}")
        ctx.log(f"Profile: {self.config.profile}; auth: {auth_desc}{scope_desc}{lic_desc}{excl_desc}; phases: {', '.join(todo) or 'none'}")
        ctx.plan([(k, self.PHASES[k][2]) for k in todo])
        # the UI's stage stepper needs every planned phase before the first one starts
        ctx.emit("plan", data={"phases": [{"key": k, "label": self.PHASES[k][0]} for k in todo]})

        exclude_fn = (lambda p: is_excluded(p, self.config.exclude_paths, source)) \
            if (is_dir and self.config.exclude_paths) else None
        norm = FindingNormalizer(source if is_dir else "", strip_root=bool(self.config.repo_url),
                                 exclude_fn=exclude_fn)  # one per scan: duplicates cross phases
        self._excluded_count = norm.excluded_count
        if self.scan_id is None:
            self._history_start()
        try:
            for idx, key in enumerate(todo, 1):
                label, tools, _ = self.PHASES[key]
                phase_t0 = time.monotonic()
                ctx.start_phase(key, f"{label}: {tools}")
                self.logger.info(f"Phase: {label} ({targets[key]})")
                # the built-in scanner and each enabled adapter get a slice of the phase bar
                adapters = adapters_for(key, self.config)
                adapter_names = ", ".join(a.name for a in adapters) if adapters else "none"
                ctx.log(f"Stage {idx}/{len(todo)} ({label}) — running built-in checks, then adapters: {adapter_names}")
                weights = [self.BUILTIN_WEIGHT.get(key, 1.0)] + [a.weight for a in adapters]
                edges = [100 * sum(weights[:i]) / sum(weights) for i in range(len(weights) + 1)]
                scanner = self.scanners[key]
                scanner.ctx = ctx.scope(edges[0], edges[1]) if adapters else ctx
                found = []
                try:
                    found = await self.run_single_scan(key, targets[key])
                except Exception as e:
                    msg = scrub(str(e), secrets)
                    self.logger.error(f"Phase '{label}' failed: {msg}")
                    ctx.emit("error", message=f"{label} failed: {msg}")
                    # the built-in tools of this phase may not have reported: never let that read as clean
                    tool_status(ctx, key, "failed", 0, f"the built-in {label} check crashed: {msg}")
                raw_count = len(found)
                excl_before = norm.excluded_count
                new = self._add_findings(norm, found, key, ctx, secrets=secrets)
                for a, lo, hi in zip(adapters, edges[1:], edges[2:]):
                    a.ctx = ctx.scope(lo, hi, a.name)
                    try:
                        found = await a.run(targets[key])
                    except Exception as e:  # ScanCancelled is a BaseException and passes through
                        msg = scrub(str(e), secrets)
                        self.logger.error(f"Tool '{a.name}' failed: {msg}")
                        a.ctx.emit("tool_status", message="failed",
                                   data={"tool": a.name, "status": "failed", "findings": 0, "detail": msg})
                        found = []
                    raw_count += len(found)
                    new += self._add_findings(norm, found, key, ctx, secrets=secrets)
                self._excluded_count = norm.excluded_count
                self._save_findings(norm.findings)  # progressive save
                excl_here = norm.excluded_count - excl_before
                merged = max(0, raw_count - new - excl_here)
                merge_note = f", {merged} duplicate(s) merged" if merged else ""
                excl_note = f", {excl_here} excluded" if excl_here else ""
                ctx.log(f"Finished {label} in {time.monotonic() - phase_t0:.1f}s — {new} new finding(s){merge_note}{excl_note}")
                ctx.end_phase(new)
        except ScanCancelled:
            self.cancelled = True
            self.logger.info("Scan cancelled by user")
            findings = norm.findings
            self._excluded_count = norm.excluded_count
            self._save_findings(findings)
            self._history_finish(findings, "cancelled", ctx)
            ctx.emit("cancelled", message=f"Cancelled - {len(findings)} findings kept")
            return findings

        findings = norm.findings
        self._excluded_count = norm.excluded_count

        sbom_path = getattr(self, "_sbom_path", None)
        if sbom_path:
            from scanners.sbom import SbomError, write_sbom
            if not is_dir:
                raise SbomError("SBOM export requires a source folder or repository.")
            ctx.log("Generating CycloneDX SBOM with Syft...", tool="syft")
            await asyncio.to_thread(write_sbom, source, sbom_path, ctx)

        self._generate_final_report(findings)
        self._history_finish(findings, "complete", ctx)
        sev_counts = {s: 0 for s in ("Critical", "High", "Medium", "Low", "Info")}
        for f in findings:
            key_s = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
            if key_s in sev_counts:
                sev_counts[key_s] += 1
        statuses = list((getattr(ctx, "tool_statuses", None) or {}).values())
        ok_n = sum(1 for t in statuses if t.get("status") == "ok")
        skip_n = sum(1 for t in statuses if t.get("status") == "skipped")
        bad_n = sum(1 for t in statuses if t.get("status") in ("missing", "failed", "timeout"))
        sev_line = ", ".join(f"{k}: {v}" for k, v in sev_counts.items())
        excl_summary = (f" | path exclusions: {len(self.config.exclude_paths)} pattern(s), "
                        f"{self._excluded_count} finding(s) filtered") if self.config.exclude_paths else ""
        ctx.log(
            f"Summary ({time.monotonic() - scan_t0:.1f}s) — {sev_line} | scanners: {ok_n} ok, {skip_n} skipped, {bad_n} issue(s)"
            f"{excl_summary}"
        )
        ctx.emit("complete", message=f"Scan complete - {len(findings)} findings")
        self.logger.info("Scan complete!")
        return findings
    
    # Built-in scanner's share of its phase bar vs. adapters (each adapter has its own weight)
    BUILTIN_WEIGHT = {"dast": 4.0}

    @staticmethod
    def _add_findings(norm, found, phase, ctx, secrets=()) -> int:
        """Normalize/dedupe, scrub credentials, and stream findings; returns how many were new."""
        new = 0
        for f in found:
            scrub_finding(f, secrets)
            before_ex = norm.excluded_count
            f, is_new = norm.add(f, phase)
            if norm.excluded_count > before_ex:      # filtered by exclude_paths: never stream it
                continue
            scrub_finding(f, secrets)
            new += is_new
            ctx.emit("finding" if is_new else "finding_updated", data=f.to_dict())
        return new

    def _history_start(self):
        """Record the scan in the history DB; a DB problem must never break a scan."""
        if not self.record_history:
            return
        try:
            self.scan_id = ScanHistory(self.history_db).start_scan(
                self.target_url, self.config.repo_url or self.source_path, self.config.profile,
                project_id=self.config.project_id)   # a repository's identity is its URL, not the temporary clone folder
        except Exception as e:
            self.scan_id = None
            self.logger.warning(f"Scan history unavailable: {e}")

    def _history_finish(self, findings: List[Finding], status: str, ctx=None):
        if not self.record_history or self.scan_id is None:
            return
        try:
            ScanHistory(self.history_db).finish_scan(
                self.scan_id, [f.to_dict() for f in findings], status,
                tools=self._tool_statuses(ctx),
                exclude_paths=list(self.config.exclude_paths),
                excluded_count=self._excluded_count)
        except Exception as e:
            self.logger.warning(f"Could not save scan history: {e}")

    def _tool_statuses(self, ctx) -> List[dict]:
        """Each tool's last status, details capped and with the scan's credentials blanked out."""
        secrets = [s for s in self.config.auth.secrets() if s]
        out = []
        for t in (getattr(ctx, "tool_statuses", None) or {}).values():
            detail = str(t.get("detail") or "")
            for s in secrets:
                detail = detail.replace(s, "***")
            out.append({**t, "detail": detail[:300]})
        return out

    def _save_findings(self, findings: List[Finding]):
        """Save findings to JSON file."""
        try:
            output_file = self.output_dir / "scan_results.json"
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump([finding.to_dict() for finding in findings], f, indent=2, ensure_ascii=False)
        except Exception as e:
            self.logger.error(f"Failed to save findings: {e}")
    
    def _generate_final_report(self, findings: List[Finding]):
        """Generate final report."""
        try:
            output_file = self.output_dir / "scan_results.json"
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump([finding.to_dict() for finding in findings], f, indent=2, ensure_ascii=False)
            
            self.logger.info(f"Final report saved to: {output_file}")
        except Exception as e:
            self.logger.error(f"Failed to generate final report: {e}")