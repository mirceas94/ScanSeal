"""Checkov: infrastructure-as-code checks (Terraform, Kubernetes, CloudFormation, Dockerfile, ARM).
Offline (--skip-download). Without a Prisma API key Checkov gives no severity, so one is derived from the check name."""

import json
import os
import re

from scanners.data_types import Severity
from tools.adapters import register, ToolAdapter, ToolError

_FRAMEWORKS = ("terraform", "kubernetes", "cloudformation", "dockerfile", "arm")
_SKIP_DIRS = ".git,.venv,venv,node_modules,__pycache__,site-packages,build,dist"
# shortcut: keyword heuristic, upgrade when Checkov exposes severity without an API key
_MEDIUM = re.compile(r"public|encrypt|unrestricted|0\.0\.0\.0|privileged|root|secret|password|https|tls|logging disabled", re.I)


@register
class CheckovAdapter(ToolAdapter):
    name = "checkov"
    min_profile = "standard"  # heavy Python IaC startup: keep Quick snappy, run in Standard & Deep
    ok_codes = (0, 1)        # exit 1 = failed checks
    timeout = 600

    def build_cmd(self, exe, target, workdir):
        # Checkov reads .checkov.yaml from the scanned folder, and that file can point it at Python files to load
        # (external-checks-dir) or at a file to write. No option turns this off, so such a folder is not scanned.
        own = [n for n in (".checkov.yaml", ".checkov.yml") if os.path.exists(os.path.join(target, n))]
        if own:
            raise ToolError(f"not run: the folder has its own {own[0]}, which can make Checkov run code from the "
                            "folder. Remove the file to scan with Checkov.")
        self.cwd = target  # checkov crashes in os.path.relpath when the cwd is on another drive than the target
        return [exe, "-d", target, "--framework", *_FRAMEWORKS, "-o", "json", "--quiet", "--compact",
                "--skip-download", "--skip-path", "node_modules", "--skip-path", ".venv", "--skip-path", ".git"]

    def parse(self, result, workdir):
        text = (result.stdout or "").strip()
        if not text:
            err = (result.stderr or "").strip()
            if result.returncode != 0 or err:
                raise ToolError(err[-400:] if err else f"Checkov exited with code {result.returncode} and produced no output")
            return []
        starts = [p for p in (text.find("["), text.find("{")) if p >= 0]
        if not starts:
            err = (result.stderr or text).strip()
            raise ToolError(err[-400:])
        data, _ = json.JSONDecoder().raw_decode(text[min(starts):])
        findings = []
        for rep in data if isinstance(data, list) else [data]:
            for c in (rep.get("results") or {}).get("failed_checks", []):  # no IaC files: bare summary dict, no "results"
                name = c["check_name"]
                sev = Severity.MEDIUM if _MEDIUM.search(name) else Severity.LOW
                findings.append(self.finding(
                    f"{name} ({c['check_id']})", sev, description=f"{name} (resource: {c.get('resource')})",
                    file=c.get("file_abs_path") or c["file_path"], line=(c.get("file_line_range") or [None])[0],
                    rule_id="checkov." + c["check_id"],
                    remediation=f"See {c['guideline']}" if c.get("guideline") else "",
                    references=[c["guideline"]] if c.get("guideline") else []))
        return findings
