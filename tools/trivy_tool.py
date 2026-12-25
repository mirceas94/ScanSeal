"""
Trivy Integration Module
========================

Dependency / secret / container scanning with the Trivy CLI.
    trivy fs <dir>        vulnerable packages (lockfiles, requirements.txt, ...) and secrets
    trivy image <name>    container image scan

Install: winget install AquaSecurity.Trivy   (first run downloads the vulnerability DB)
"""

import json
import logging
from typing import List

from scanners.data_types import Finding, Severity
from scanners.exclude import trivy_skip_args
from tools.binpath import which
from scanners.events import arun_cmd, ticking

_SEV = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW, "UNKNOWN": Severity.INFO}


def parse_trivy_json(output: str, source: str = "Trivy") -> List[Finding]:
    """Turn `trivy --format json` output into Findings (vulnerabilities and secrets)."""
    findings: List[Finding] = []
    try:
        data = json.loads(output)
    except (json.JSONDecodeError, TypeError):
        logging.error("Failed to parse Trivy JSON output")
        return findings

    for res in data.get("Results") or []:
        target = res.get("Target", "")
        for v in res.get("Vulnerabilities") or []:
            vid = v.get("VulnerabilityID", "")
            fixed = v.get("FixedVersion")
            findings.append(Finding(
                id=f"TRIVY-{vid}-{v.get('PkgName', '')}",
                type=f"Vulnerable dependency: {v.get('PkgName', '')} ({vid})",
                severity=_SEV.get(v.get("Severity", "UNKNOWN"), Severity.INFO),
                owasp_category="A06:2021 - Vulnerable and Outdated Components",
                location=f"{target} -> {v.get('PkgName', '')}@{v.get('InstalledVersion', '')}",
                description=v.get("Title") or v.get("Description", "")[:300],
                tool_source=[source],
                evidence=f"Installed {v.get('InstalledVersion', '')}; fixed in {fixed or 'no fix available'}",
                remediation=f"Upgrade {v.get('PkgName', '')} to {fixed}" if fixed else "No fixed version published yet; consider an alternative or mitigation.",
                references=(v.get("References") or [])[:3],
                cve_ids=[vid] if vid.startswith("CVE-") else [],
                cwe_ids=v.get("CweIDs") or [],
                cvss_score=max((c.get("V3Score") or 0 for c in (v.get("CVSS") or {}).values()), default=0) or None,
            ))
        for s in res.get("Secrets") or []:
            findings.append(Finding(
                id=f"TRIVY-SECRET-{s.get('RuleID', '')}",
                type=f"Hardcoded secret: {s.get('Title', s.get('RuleID', ''))}",
                severity=_SEV.get(s.get("Severity", "HIGH"), Severity.HIGH),
                owasp_category="A02:2021 - Cryptographic Failures",
                location=f"{target}:{s.get('StartLine', 0)}",
                description=s.get("Title", "Secret detected"),
                tool_source=[source],
                evidence=s.get("Match", ""),
                remediation="Remove the secret from source, rotate it, and load it from a secret store.",
                references=[], cve_ids=[],
            ))
    return findings


# Trivy license categories -> our severity. Copyleft ("restricted", "reciprocal") is Low, unknown is Info, "forbidden" is
# capped at Medium. Permissive and notice licenses are not reported.
_LICENSE_SEV = {"forbidden": Severity.MEDIUM, "restricted": Severity.LOW, "reciprocal": Severity.LOW, "unknown": Severity.INFO}


def parse_trivy_licenses(output: str, source: str = "Trivy") -> List[Finding]:
    """License notes from `trivy fs --scanners license`. Compliance notes, not vulnerabilities: capped at Medium, rule
    trivy.license, and kept apart from CVE findings by scanners/normalize.py."""
    try:
        data = json.loads(output)
    except (json.JSONDecodeError, TypeError):
        logging.error("Failed to parse Trivy license output")
        return []
    findings: List[Finding] = []
    for res in data.get("Results") or []:
        for lic in res.get("Licenses") or []:
            cat = (lic.get("Category") or "").lower()
            sev = _LICENSE_SEV.get(cat)
            if sev is None:
                continue
            pkg, name = lic.get("PkgName", ""), lic.get("Name", "")
            findings.append(Finding(
                id=f"TRIVY-LICENSE-{name}-{pkg}",
                type=f"License note: {name} ({pkg})",
                severity=sev,
                owasp_category="",
                location=f"{lic.get('FilePath') or res.get('Target', '')} -> {pkg}",
                description=f"{pkg} is licensed under {name} ({cat}). This is a licensing compliance note, not a security vulnerability.",
                tool_source=[source],
                evidence=f"License {name}, category {cat}",
                remediation="Check this license with your legal or compliance owner; replace the package if its license is not allowed.",
                references=[lic["Link"]] if lic.get("Link") else [],
                cve_ids=[], cwe_ids=[], rule_id="trivy.license",
            ))
    return findings


class TrivyScanner:
    """Runs the Trivy CLI. Returns [] (with a log line) if Trivy is missing."""

    def __init__(self, target_path: str = ".", ctx=None, exclude_paths=()):
        self.target_path = target_path
        self.ctx = ctx
        self.exclude_paths = list(exclude_paths or ())
        self.binary = which("trivy")
        self.error = ""  # why the last run returned nothing, if it failed

    def is_installed(self) -> bool:
        return self.binary is not None

    async def _exec(self, args: List[str], timeout: int = 900):
        """stdout of `trivy <args> --format json`, or None when it did not run (self.error says why)."""
        self.error = ""
        if not self.binary:
            logging.error("Trivy not installed (winget install AquaSecurity.Trivy)")
            self.error = "not installed"
            return None
        cmd = [self.binary, *args[:1], "--format", "json", "--quiet", *args[1:]]
        async with ticking(self.ctx, "trivy", timeout):
            proc = await arun_cmd(cmd, self.ctx, timeout=timeout)
        if proc.returncode != 0:
            logging.error("Trivy failed (%s): %s", proc.returncode, proc.stderr[-300:])
            self.error = (proc.stderr[-300:] or f"exit code {proc.returncode}").strip()
            return None
        return proc.stdout

    async def _run(self, args: List[str], timeout: int = 900) -> List[Finding]:
        out = await self._exec(args, timeout)
        return [] if out is None else parse_trivy_json(out)

    def _fs_skip_args(self) -> List[str]:
        return trivy_skip_args(getattr(self, "exclude_paths", ()) or ())

    async def scan_licenses(self) -> List[Finding]:
        """License notes only: its own run, so its output never mixes with the CVE findings."""
        out = await self._exec(["fs", "--scanners", "license", *self._fs_skip_args(), self.target_path])
        return [] if out is None else parse_trivy_licenses(out)

    async def scan_all(self) -> List[Finding]:
        """Filesystem scan: dependency vulnerabilities + secrets."""
        return await self._run(["fs", "--scanners", "vuln,secret", *self._fs_skip_args(), self.target_path])

    async def scan_docker_image(self, image_name: str) -> List[Finding]:
        return await self._run(["image", image_name])
