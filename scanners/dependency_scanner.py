"""
Dependency Scanner Module
=========================

Scans software dependencies for known vulnerabilities:
- npm/pnpm/yarn packages (Node.js)
- pip/python packages (Python)
- Maven/Gradle packages (Java)
- Docker container images
"""

import json
import os
import subprocess
import logging
import time
from typing import List

from scanners.data_types import Finding, Severity
from scanners.exclude import trivy_skip_args
from tools.binpath import which
from scanners.events import arun_cmd, ticking, tool_status

# Try to import tool modules for better integration
try:
    from tools.trivy_tool import TrivyScanner
    TRIVY_TOOL_AVAILABLE = True
except ImportError:
    TRIVY_TOOL_AVAILABLE = False
    logging.warning("Trivy tool module not available; using npm/pip-audit fallback")


class DependencyScanner:
    """Software dependency vulnerability scanner."""
    
    def __init__(self, exclude_paths=()):
        logging.info("Dependency Scanner initialized")
        self.exclude_paths = list(exclude_paths or ())

        # Package manager paths to check
        self.package_managers = {
            'npm': ['package.json', 'pnpm-lock.yaml'],
            'pip': ['requirements.txt', 'pyproject.toml'],
            'maven': ['pom.xml'],
            'gradle': ['build.gradle']
        }
        self.root = "."  # the scanned folder; scan() sets it
        self.licenses = False  # license notes from Trivy; the orchestrator sets it from ScanConfig.licenses (off by default)

    async def _license_notes(self, trivy_scanner, ctx) -> List[Finding]:
        """Trivy license notes. A failure here only logs: the CVE results above stay good."""
        try:
            notes = await trivy_scanner.scan_licenses()
        except Exception as e:  # ScanCancelled is a BaseException and passes through
            logging.warning(f"Trivy license scan failed: {e}")
            if ctx:
                ctx.log(f"Trivy license notes skipped: {e}", tool="trivy")
            return []
        if trivy_scanner.error and ctx:
            ctx.log(f"Trivy license notes skipped: {trivy_scanner.error}", tool="trivy")
        return notes

    async def scan(self, target: str = "") -> List[Finding]:
        """Orchestrator entry point. The process never changes into the scanned folder: on Windows a tool lookup
        would then find a program planted there, and Trivy would read the folder's own trivy.yaml."""
        if not os.path.isdir(target):
            logging.info(f"Dependency scan skipped, not a directory: {target}")
            return []
        self.root = os.path.abspath(target)
        return await self.scan_all_dependencies()

    async def scan_all_dependencies(self) -> List[Finding]:
        """Run comprehensive dependency scan across all package managers."""
        
        findings = []
        ctx = getattr(self, 'ctx', None)

        # Trivy covers every ecosystem; the package-manager checks are the fallback when it cannot run
        if TRIVY_TOOL_AVAILABLE:
            exclude_paths = getattr(self, "exclude_paths", ()) or ()
            trivy_scanner = TrivyScanner(self.root, ctx=ctx, exclude_paths=exclude_paths)
            if not trivy_scanner.is_installed():
                tool_status(ctx, "trivy", "missing", 0, "not installed; ran npm audit and pip-audit instead")
            else:
                if ctx:
                    ctx.log("Running Trivy filesystem vulnerability & secret scan (timeout 900s)", tool="trivy")
                t0 = time.monotonic()
                try:
                    logging.info("Using Trivy tool for dependency scanning")
                    trivy_findings = await trivy_scanner.scan_all()
                except subprocess.TimeoutExpired:
                    tool_status(ctx, "trivy", "timeout", 0, "no result within 900 s")
                except Exception as e:  # ScanCancelled is a BaseException and passes through
                    logging.warning(f"Trivy tool failed: {str(e)}")
                    tool_status(ctx, "trivy", "failed", 0, str(e))
                else:
                    if trivy_scanner.error:
                        tool_status(ctx, "trivy", "failed", 0, trivy_scanner.error)
                    else:
                        logging.info(f"Trivy scan complete: {len(trivy_findings)} findings")
                        if ctx:
                            ctx.log(
                                f"Finished Trivy in {time.monotonic() - t0:.1f}s — {len(trivy_findings)} finding(s)",
                                tool="trivy",
                            )
                        tool_status(ctx, "trivy", "ok", len(trivy_findings))
                        notes = []
                        if self.licenses:
                            if ctx:
                                ctx.log("Running Trivy dependency license check", tool="trivy")
                            notes = await self._license_notes(trivy_scanner, ctx)
                            if ctx:
                                ctx.log(f"Trivy license check complete — {len(notes)} license note(s)", tool="trivy")
                        return list(trivy_findings) + notes
        else:
            tool_status(ctx, "trivy", "missing", 0, "the Trivy module could not be loaded")

        # Fallback: basic package manager checks
        logging.info("Falling back to basic package manager checks")
        
        # Check Node.js dependencies
        npm_findings = await self.check_npm_dependencies()
        for f in npm_findings:
            findings.append(f)
        
        # Check Python dependencies
        pip_findings = await self.check_pip_dependencies()
        for f in pip_findings:
            findings.append(f)
        
        # No Maven check: running mvn in an untrusted project runs that project's build extensions.
        return findings
    
    async def check_npm_dependencies(self) -> List[Finding]:
        """Scan npm packages with `npm audit --json` (needs package.json)."""
        ctx = getattr(self, 'ctx', None)
        if not os.path.exists(os.path.join(self.root, 'package.json')):
            tool_status(ctx, "npm", "skipped", 0, "no package.json")
            return []
        npm = which('npm')
        if not npm:
            logging.warning("npm not found. Install Node.js to check npm dependencies.")
            tool_status(ctx, "npm", "missing", 0, "not installed")
            return []
        sev = {'critical': Severity.CRITICAL, 'high': Severity.HIGH, 'moderate': Severity.MEDIUM,
               'low': Severity.LOW, 'info': Severity.INFO}
        findings = []
        if ctx:
            ctx.log("Running npm audit --json (timeout 300s)", tool="npm")
        t0 = time.monotonic()
        try:
            async with ticking(getattr(self, 'ctx', None), 'npm', 300):
                result = await self._run_command([npm, 'audit', '--json'])  # exit 1 when vulns found
            if result.returncode not in (0, 1):
                tool_status(ctx, "npm", "failed", 0, (result.stderr or f"exit code {result.returncode}").strip())
                return []
            for name, v in json.loads(result.stdout).get('vulnerabilities', {}).items():
                fix = v.get('fixAvailable')
                findings.append(Finding(
                    id=f"NPM-{name}", type=f"Vulnerable dependency: {name}",
                    severity=sev.get(v.get('severity', 'low'), Severity.LOW),
                    owasp_category="A06:2021 - Vulnerable and Outdated Components",
                    location=f"package.json -> {name} {v.get('range', '')}",
                    description="; ".join(x.get('title', '') for x in v.get('via', []) if isinstance(x, dict)) or "Vulnerable via transitive dependency",
                    tool_source=["npm-audit"], evidence=f"range {v.get('range', '')}",
                    remediation="Run 'npm audit fix'" if fix else "No automatic fix available",
                    references=[x['url'] for x in v.get('via', []) if isinstance(x, dict) and 'url' in x][:3],
                    cve_ids=[]))
        except subprocess.TimeoutExpired:
            tool_status(ctx, "npm", "timeout", 0, "no result within 300 s")
            return []
        except Exception as e:  # ScanCancelled is a BaseException and passes through
            logging.error(f"npm dependency scan failed: {e}")
            tool_status(ctx, "npm", "failed", 0, str(e))
            return []
        if ctx:
            ctx.log(f"Finished npm audit in {time.monotonic() - t0:.1f}s — {len(findings)} finding(s)", tool="npm")
        tool_status(ctx, "npm", "ok", len(findings))
        return findings

    async def check_pip_dependencies(self) -> List[Finding]:
        """Scan requirements.txt with `pip-audit -f json`."""
        ctx = getattr(self, 'ctx', None)
        req = os.path.join(self.root, 'requirements.txt')
        if not os.path.exists(req):
            tool_status(ctx, "pip-audit", "skipped", 0, "no requirements.txt")
            return []
        pip_audit = which('pip-audit')
        if not pip_audit:
            logging.warning("pip-audit not found. Install with 'pip install pip-audit'")
            tool_status(ctx, "pip-audit", "missing", 0, "not installed")
            return []
        findings = []
        if ctx:
            ctx.log("Running pip-audit on requirements.txt (--no-deps, timeout 300s)", tool="pip-audit")
        t0 = time.monotonic()
        try:
            # --no-deps --disable-pip: without them pip-audit lets pip resolve the file, which downloads and builds
            # whatever the file names (code execution). The price: only requirements pinned with == are audited.
            # --cache-dir: by default pip-audit fills pip's own cache (%LOCALAPPDATA%\pip\cache), which stayed behind after
            # uninstall (VM run 7); here it lives in the app's data folder, which "remove my data" deletes.
            cache = os.path.join(os.path.expanduser("~"), ".scanseal", "pip-audit-cache")
            async with ticking(getattr(self, 'ctx', None), 'pip-audit', 300):
                result = await self._run_command([pip_audit, '-r', req, '--no-deps', '--disable-pip', '--cache-dir', cache, '-f', 'json'])  # exit 1 when vulns found
            if result.returncode not in (0, 1):
                tool_status(ctx, "pip-audit", "failed", 0, (result.stderr or f"exit code {result.returncode}").strip())
                return []
            for dep in json.loads(result.stdout).get('dependencies', []):
                for v in dep.get('vulns', []):
                    cves = [a for a in [v['id'], *v.get('aliases', [])] if a.startswith('CVE-')]
                    fixes = v.get('fix_versions', [])
                    findings.append(Finding(
                        id=f"PIP-{v['id']}", type=f"Vulnerable dependency: {dep['name']} ({v['id']})",
                        severity=Severity.MEDIUM,  # pip-audit reports no severity
                        owasp_category="A06:2021 - Vulnerable and Outdated Components",
                        location=f"requirements.txt -> {dep['name']}=={dep['version']}",
                        description=v.get('description', '')[:300], tool_source=["pip-audit"],
                        evidence=f"Installed {dep['version']}; fixed in {', '.join(fixes) or 'no fix available'}",
                        remediation=f"Upgrade {dep['name']} to {fixes[0]}" if fixes else "No fix published yet",
                        references=[], cve_ids=cves))
        except subprocess.TimeoutExpired:
            tool_status(ctx, "pip-audit", "timeout", 0, "no result within 300 s")
            return []
        except Exception as e:  # ScanCancelled is a BaseException and passes through
            logging.error(f"pip dependency scan failed: {e}")
            tool_status(ctx, "pip-audit", "failed", 0, str(e))
            return []
        if ctx:
            ctx.log(f"Finished pip-audit in {time.monotonic() - t0:.1f}s — {len(findings)} finding(s)", tool="pip-audit")
        tool_status(ctx, "pip-audit", "ok", len(findings))
        return findings

    async def check_trivy_scan(self) -> List[Finding]:
        """Run Trivy for comprehensive dependency scanning."""
        
        findings = []
        
        try:
            
            # Try different scan targets
            scans = [
                ('--scan', 'local'),  # Local filesystem scan
                ('--dir', '.', '--format', 'json'),  # Directory scan
                ('-f', 'python'),  # Python-specific
            ]
            
            for args in scans:
                skip_args = trivy_skip_args(getattr(self, "exclude_paths", ()) or ())
                cmd = (['trivy'] + args + skip_args + ['.']) if args else ['trivy']
                
                result = await self._run_command(cmd)
                
                # Parse Trivy JSON output if available
                if result.returncode == 0:
                    # Would need to parse Trivy JSON response
                    pass
                
        except FileNotFoundError:
            logging.warning("Trivy not found. Install from https://trivy.dev/")
        except Exception as e:
            logging.error(f"Trivy scan failed: {str(e)}")
        
        return findings
    
    async def _run_command(self, cmd: List[str]) -> subprocess.CompletedProcess:
        """Run shell command and return result."""
        
        import subprocess
        
        try:
            return await arun_cmd(cmd, getattr(self, 'ctx', None), timeout=300, cwd=self.root)  # npm audit reads the working folder
        except subprocess.TimeoutExpired:
            logging.error(f"Command timed out: {' '.join(cmd)}")
            raise TimeoutError("Dependency scan command timed out")
        except Exception as e:
            logging.error(f"Command failed: {str(e)}")
            raise
