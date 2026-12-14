"""Bandit: Python static analysis (complements Semgrep). Output: `bandit -f json`."""

import json
import os

from scanners.data_types import Severity
from tools.adapters import register, ToolAdapter, ToolError, severity_from

_SKIP_DIRS = ".git,.venv,venv,env,node_modules,__pycache__,site-packages,build,dist"


@register
class BanditAdapter(ToolAdapter):
    name = "bandit"
    ok_codes = (0, 1)        # exit 1 = issues found
    timeout = 600

    def build_cmd(self, exe, target, workdir):
        # B101 (assert) is noise in tests; -x skips vendored/virtualenv trees
        return [exe, "-r", target, "-f", "json", "-q", "--skip", "B101", "-x",
                ",".join(os.path.join(target, d) for d in _SKIP_DIRS.split(","))]

    def parse(self, result, workdir):
        text = (result.stdout or "").strip()
        if not text:
            err = (result.stderr or "").strip()
            if result.returncode != 0 or err:
                raise ToolError(err[-400:] if err else f"Bandit exited with code {result.returncode} and produced no output")
            return []
        data = json.loads(text)
        findings = []
        for r in data.get("results", []):
            # confidence LOW findings are mostly guesses: drop them one level in severity
            sev = severity_from(r.get("issue_severity"), Severity.MEDIUM)
            if r.get("issue_confidence") == "LOW" and sev in (Severity.HIGH, Severity.MEDIUM):
                sev = Severity.LOW if sev == Severity.MEDIUM else Severity.MEDIUM
            findings.append(self.finding(
                r["issue_text"].rstrip(".") + f" ({r['test_id']})", sev,
                description=r["issue_text"], file=r["filename"], line=r.get("line_number"),
                cwe=[(r.get("issue_cwe") or {}).get("id") or 0], rule_id="bandit." + r["test_id"],
                evidence=(r.get("code") or "").strip()[:300],
                remediation=f"See {r['more_info']}" if r.get("more_info") else "",
                references=[r["more_info"]] if r.get("more_info") else []))
        return findings
