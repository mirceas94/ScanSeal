"""
SAST Scanner Module
===================

Performs Static Application Security Testing (SAST) including:
- Source code analysis with Semgrep
- Git history scanning with Gitleaks for secrets
- Code pattern detection for common vulnerabilities
"""

import json
import os
import re
import subprocess
import logging
import time
from pathlib import Path
from typing import List, Optional
from dataclasses import dataclass

from scanners.data_types import Finding, Severity
from scanners.exclude import is_excluded, semgrep_exclude_args
from tools.binpath import which
from scanners.events import arun_cmd, ticking, tool_status

# Files the built-in secret check reads: code, config and script types (secrets mostly sit in .env, .yml, .json, .properties),
# plus .env files with any suffix. Dependency and build folders, and anything over 1 MB, are skipped.
SECRET_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".php", ".asp", ".aspx", ".cs", ".cshtml", ".vb", ".vbs",
               ".go", ".rb", ".kt", ".swift", ".rs", ".sh", ".bash", ".ps1", ".bat", ".cmd",
               ".env", ".txt", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".config", ".properties", ".xml", ".tf", ".tfvars"}
SECRET_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".tox", ".mypy_cache", ".idea", ".vscode"}
SECRET_MAX_BYTES = 1024 * 1024


def secret_files(root, exclude_paths=()):
    """Paths under `root` worth a secret pattern check (see SECRET_EXTS), without descending into SECRET_SKIP_DIRS
    or folders/files matching `exclude_paths`."""
    patterns = tuple(exclude_paths or ())
    for folder, dirs, files in os.walk(root):
        if patterns:
            dirs[:] = [d for d in dirs if d not in SECRET_SKIP_DIRS
                       and not is_excluded(os.path.join(folder, d), patterns, root)]
        else:
            dirs[:] = [d for d in dirs if d not in SECRET_SKIP_DIRS]
        for name in files:
            low = name.lower()
            if os.path.splitext(low)[1] in SECRET_EXTS or low.startswith(".env"):
                path = os.path.join(folder, name)
                if patterns and is_excluded(path, patterns, root):
                    continue
                try:
                    if os.path.getsize(path) <= SECRET_MAX_BYTES:
                        yield path
                except OSError:
                    pass

# SEMGREP_TOOL_AVAILABLE is handled in analyze_code method

# Gitleaks' own git log options, plus three that stop a scanned repository's .git/config from naming a program
# for git to run (a textconv or external diff driver, a signature checker). Giving --log-opts replaces the defaults.
GITLEAKS_LOG_OPTS = "--full-history --all --diff-filter=tuxdb --no-textconv --no-ext-diff --no-show-signature"


@dataclass
class SASTResult:
    """Result from a single SAST analysis run."""
    severity: Severity
    message: str
    location: str
    rule_id: str
    file_path: Optional[str] = None
    
    def to_finding(self, tool_source: str, evidence: str) -> Finding:
        return Finding(
            id="",  # Set by orchestrator
            type=(self.message.split(". ")[0][:80] if self.message else "Unknown"),
            severity=self.severity,
            owasp_category="A05:2023 - Security Misconfiguration",
            location=self.location,
            description=self.message,
            tool_source=[tool_source],
            evidence=evidence,
            remediation="Fix the issue identified at {location}".format(location=self.location),
            references=["https://semgrep.dev/"],
            cve_ids=[],
            rule_id=self.rule_id,
        )


_CONFIG_EXT = (".env", ".ini", ".cfg", ".conf", ".properties", ".yml", ".yaml", ".toml", ".txt")


def _is_config(path: str) -> bool:
    """Key=value files, where a secret is often written without quotes (.env, .env.local, YAML, INI, ...)."""
    name = os.path.basename(path).lower()
    return name.startswith(".env") or name.endswith(_CONFIG_EXT)


class SASTScanner:
    """Static Application Security Testing scanner."""
    
    def __init__(self, config_path: Optional[str] = None):
        self.config_path = config_path or str(Path(__file__).parent.parent / "configs" / "semgrep.yml")
        self.exclude_paths = []
        
        # Semgrep default rules for web application security
        self.default_rules = [
            "security/python",
            "security/javascript", 
            "security/generic",
            "secrets",
            "owasp-top-10"
        ]
        
        logging.debug("SAST Scanner initialized with config: " + self.config_path)
    
    async def scan(self, target: str = ""):
        """Orchestrator entry point; analyze_code skips non-path targets."""
        return await self.analyze_code(target)

    async def analyze_code(
        self,
        target_url,
        rules_config: Optional[str] = None,
        rules: Optional[List[str]] = None
    ):
        """
        Analyze codebase for security vulnerabilities using Semgrep.
        Uses Semgrep tool module if available, falls back to direct subprocess.
        
        Args:
            target_url: URL to analyze (or path to source files)
            rules_config: Path to custom Semgrep config file
            rules: List of rule categories to scan
            
        Returns:
            List of SAST findings
        """
        
        findings = []
        
        # Fallback: direct subprocess execution (no external tools needed)
        logging.info("Running SAST analysis...")
        
        if target_url.startswith("http"):
            logging.info("Target is URL: " + target_url)
        elif os.path.exists(target_url):
            target_path = Path(target_url)
            if target_path.is_file():
                findings.extend(await self._scan_single_file(str(target_path)))
            elif target_path.is_dir():
                findings.extend(await self._scan_directory(str(target_path)))
                if (target_path / ".git").exists():
                    findings.extend(await self._check_secrets_git_history(str(target_path)))
                else:
                    tool_status(getattr(self, 'ctx', None), "gitleaks", "skipped", 0, "the folder is not a git repository")
                # Always run secret checks even without Semgrep
                logging.info("Running secret pattern checks...")
                ctx = getattr(self, 'ctx', None)
                exclude_paths = getattr(self, "exclude_paths", ()) or ()
                candidates = list(secret_files(target_path, exclude_paths))
                if exclude_paths:
                    source_root = str(target_path)
                    candidates = [p for p in candidates
                                  if not is_excluded(p, exclude_paths, source_root)]
                if ctx:
                    ctx.log(f"Scanning {len(candidates)} file(s) with built-in secret patterns", tool="secrets")
                t_sec = time.monotonic()
                secrets = []
                for file_path in candidates:
                    secrets.extend(await self._check_secrets_in_file(file_path))
                findings.extend(secrets)
                if ctx:
                    ctx.log(f"Finished secret pattern scan in {time.monotonic() - t_sec:.1f}s — {len(secrets)} match(es)", tool="secrets")
                tool_status(ctx, "secrets", "ok", len(secrets))
            else:
                logging.error("Target not found: " + target_url)
        else:
            logging.error("Invalid target: " + target_url)

        # callers (GUI, orchestrator) expect Finding objects, not SASTResult
        return [r.to_finding("sast", r.rule_id) for r in findings]
    
    def _convert_finding_to_result(self, finding):
        """Convert tool Finding to SASTResult format."""
        return SASTResult(
            severity=finding.severity if hasattr(finding, "severity") else Severity.MEDIUM,
            message=finding.description if hasattr(finding, "description") else str(finding),
            location=finding.location if hasattr(finding, "location") else "unknown",
            rule_id=finding.id if hasattr(finding, "id") else "unknown"
        )
    
    async def _scan_directory(self, directory):
        """Scan entire directory for security issues."""
        
        findings = []
        ctx = getattr(self, 'ctx', None)
        semgrep = which("semgrep")
        if not semgrep:
            logging.warning("Semgrep not found. Skipping SAST analysis.")
            tool_status(ctx, "semgrep", "missing", 0, "not installed")
            return findings

        exclude_paths = getattr(self, "exclude_paths", ()) or ()
        try:
            exclude_args = semgrep_exclude_args(exclude_paths)
        except ValueError:
            exclude_args = []
        cmd = [semgrep, "scan", "--json", "--quiet", "--config", self.config_path, *exclude_args, directory]
        rules = os.environ.get("SEMGREP_RULES", "")
        if rules:
            cmd[-1:-1] = ["--config", rules]
        if ctx:
            rules_desc = f"built-in rules + {rules}" if rules else "built-in rules"
            ctx.log(f"Running Semgrep ({rules_desc}, timeout 600s)", tool="semgrep")
        t0 = time.monotonic()
        try:
            async with ticking(ctx, "semgrep", 600):
                result = await arun_cmd(cmd, ctx, timeout=600)
        except subprocess.TimeoutExpired:
            tool_status(ctx, "semgrep", "timeout", 0, "no result within 600 s")
            return findings
        except Exception as e:  # ScanCancelled is a BaseException and passes through
            logging.warning("Error running Semgrep: " + str(e))
            tool_status(ctx, "semgrep", "failed", 0, str(e))
            return findings

        # exit 0 even with findings; non-zero means it did not scan (bad config, crash): say why
        if result.returncode != 0:
            tool_status(ctx, "semgrep", "failed", 0, self._semgrep_error(result))
            return findings
        findings.extend(await self._parse_semgrep_output(result))
        if ctx:
            ctx.log(f"Finished Semgrep in {time.monotonic() - t0:.1f}s — {len(findings)} finding(s)", tool="semgrep")
        tool_status(ctx, "semgrep", "ok", len(findings))
        return findings

    @staticmethod
    def _semgrep_error(result) -> str:
        try:
            errors = json.loads(result.stdout or "{}").get("errors", [])
            if errors:
                return str(errors[0].get("message", ""))
        except (ValueError, AttributeError):
            pass
        return (result.stderr or f"exit code {result.returncode}").strip()
    
    async def _scan_single_file(self, file_path):
        """Scan single file for security issues."""
        
        findings = []
        
        try:
            # Check for hardcoded secrets in files
            findings.extend(await self._check_secrets_in_file(file_path))
            
            # Run Semgrep if available
            if await self._check_semgrep():
                cmd = ["semgrep", "scan", "--json", "--quiet", "--config", self.config_path, file_path]
                result = await self._run_command(cmd, timeout=120)
                
                # Only parse if semgrep ran successfully
                if result.returncode == 0:
                    findings.extend(await self._parse_semgrep_output(result))
                else:
                    logging.warning("Semgrep returned error code: " + str(result.returncode))
            else:
                logging.warning("Semgrep not found, skipping file scan.")
                
        except Exception as e:
            logging.warning("Error scanning file " + file_path + ": " + str(e))
        
        return findings
    
    async def _check_secrets_in_file(self, file_path):
        """Check for hardcoded secrets using pattern matching."""
        
        findings = []
        
        # Common secret patterns to look for. In code a value counts only as a quoted literal of 6+ characters:
        # `password: str`, `api_key = api_key.strip()` and `password=""` are names and empty defaults, not secrets.
        # Config files (.env, YAML, INI, ...) also hold unquoted values.
        value = r"['\"]?\s*[=:]\s*" + (r"['\"]?[^\s'\"]{6,}" if _is_config(file_path) else r"['\"][^\s'\"]{6,}['\"]")
        secret_patterns = {
            "AWS_KEY": (r"AKIA[0-9A-Z]{16}", "AWS Access Key"),
            "API_KEY": (r"(?i)(api[_-]?key|apikey)" + value, "Hardcoded API Key"),
            "PASSWORD": (r"(?i)password" + value, "Hardcoded Password"),
            "SECRET": (r"(?i)(secret|private)_key" + value, "Hardcoded Secret Key"),
        }
        
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
                lines = content.split("\n")
                
                for line_num, line in enumerate(lines, 1):
                    for name, (pattern, description) in secret_patterns.items():
                        if re.search(pattern, line):
                            findings.append(SASTResult(
                                severity=Severity.HIGH,
                                message="Possible " + description + " detected",
                                location=file_path + ":" + str(line_num),
                                rule_id="secret." + name.lower(),  # no date: rule ids must be stable across runs
                                file_path=file_path
                            ))
                            break  # one finding per line; patterns are ordered most specific first

        except Exception as e:
            logging.error("Error checking secrets in " + file_path + ": " + str(e))
        
        return findings
    
    async def _check_gitleaks(self):
        """Check if Gitleaks is installed."""
        return which("gitleaks") is not None

    async def _check_secrets_git_history(self, repo_path):
        """Scan working tree and git history for secrets with Gitleaks (v8 CLI)."""
        ctx = getattr(self, 'ctx', None)
        gitleaks = which("gitleaks")
        if not gitleaks:
            logging.warning("Gitleaks not found. Skipping git history scan.")
            tool_status(ctx, "gitleaks", "missing", 0, "not installed")
            return []
        findings = []
        if ctx:
            ctx.log("Running Gitleaks across working tree and git history (timeout 300s)", tool="gitleaks")
        t0 = time.monotonic()
        try:
            # exit code 1 = leaks found, 0 = clean; report goes to stdout as JSON
            async with ticking(ctx, "gitleaks", 300):
                result = await arun_cmd(
                    [gitleaks, "detect", "--source", repo_path, "--report-format", "json",
                     "--report-path", "-", "--no-banner", "--redact", f"--log-opts={GITLEAKS_LOG_OPTS}"], ctx, timeout=300)
            if result.returncode not in (0, 1):
                tool_status(ctx, "gitleaks", "failed", 0, (result.stderr or f"exit code {result.returncode}").strip())
                return []
            for leak in json.loads(result.stdout or "[]"):
                findings.append(SASTResult(
                    severity=Severity.CRITICAL,
                    message="Secret in git history: " + leak.get("Description", "secret"),
                    location=leak.get("File", "") + ":" + str(leak.get("StartLine", 0)),
                    rule_id="gitleaks." + leak.get("RuleID", ""),
                    file_path=leak.get("File")))
        except subprocess.TimeoutExpired:
            tool_status(ctx, "gitleaks", "timeout", 0, "no result within 300 s")
            return []
        except Exception as e:  # ScanCancelled is a BaseException and passes through
            logging.warning("Error during Gitleaks scan: " + str(e))
            tool_status(ctx, "gitleaks", "failed", 0, str(e))
            return []
        if ctx:
            ctx.log(f"Finished Gitleaks in {time.monotonic() - t0:.1f}s — {len(findings)} secret(s) detected", tool="gitleaks")
        tool_status(ctx, "gitleaks", "ok", len(findings))
        return findings

    async def _check_semgrep(self):
        """Check if Semgrep is installed."""
        try:
            await self._run_command(["semgrep", "--version"])
            return True
        except FileNotFoundError:
            return False
        except Exception:
            return False
    
    async def _run_command(self, cmd, timeout=60):
        """Run shell command and return output."""
        
        try:
            return await arun_cmd(cmd, getattr(self, 'ctx', None), timeout=timeout)
        except FileNotFoundError:
            # Tool not found - return error without logging
            return subprocess.CompletedProcess(cmd, -1, "", "Tool not found")
        except Exception as e:
            logging.error("Error running command: " + str(e))
            return subprocess.CompletedProcess(cmd, -1, "", str(e))
    
    async def _parse_semgrep_output(self, result):
        """Parse Semgrep JSON output."""
        findings = []
        
        if result.returncode != 0:
            logging.warning("Semgrep returned errors: " + str(result.stderr))
        
        try:
            sev = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}
            for item in json.loads(result.stdout).get("results", []):
                extra = item.get("extra", {})
                findings.append(SASTResult(
                    severity=sev.get(extra.get("severity", "WARNING"), Severity.MEDIUM),
                    message=extra.get("message", ""),
                    location=item.get("path", "") + ":" + str(item.get("start", {}).get("line", 0)),
                    rule_id=item.get("check_id", ""),
                    file_path=item.get("path")
                ))
        except Exception as e:
            logging.error("Error parsing Semgrep output: " + str(e))
        
        return findings