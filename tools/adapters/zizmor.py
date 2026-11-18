"""zizmor: security audit of GitHub Actions workflows (injectable expressions, broad permissions, unpinned actions).
Runs only when the folder has `.github/workflows` with a workflow file. Offline always: no GitHub API calls, nothing leaves
the machine. The folder is untrusted and only read. Output: `zizmor --format json` (rows are 0-based)."""

import json
import os

from tools.adapters import register, ToolAdapter, severity_from

_WORKFLOWS = os.path.join(".github", "workflows")


def _has_workflows(root: str) -> bool:
    d = os.path.join(root, _WORKFLOWS)
    try:
        return any(f.lower().endswith((".yml", ".yaml")) for f in os.listdir(d))
    except OSError:
        return False


@register
class ZizmorAdapter(ToolAdapter):
    name = "zizmor"
    timeout = 300

    def applies(self, target):
        return _has_workflows(target)

    def build_cmd(self, exe, target, workdir):
        self._root = target
        self.cwd = target           # the relative path below makes zizmor report paths relative to the scanned folder
        return [exe, "--offline", "--no-exit-codes", "--format", "json", _WORKFLOWS]

    def parse(self, result, workdir):
        root = getattr(self, "_root", "")
        findings = []
        for r in json.loads(result.stdout or "[]"):
            locs = r.get("locations") or []
            loc = next((x for x in locs if x.get("symbolic", {}).get("kind") == "Primary"), locs[0] if locs else {})
            key = (loc.get("symbolic") or {}).get("key", {}).get("Local") or {}
            path = key.get("given_path") or key.get("verbatim_path") or ""
            if path and root and not os.path.isabs(path):
                path = os.path.join(root, path)
            row = ((loc.get("concrete") or {}).get("location") or {}).get("start_point", {}).get("row")
            det = r.get("determinations") or {}
            ident = r.get("ident") or "unknown"
            desc = r.get("desc") or ident
            findings.append(self.finding(
                f"{desc} ({ident})", severity_from(det.get("severity")), description=desc,
                file=path or None, line=row + 1 if isinstance(row, int) else None, rule_id="zizmor." + ident,
                references=[r["url"]] if r.get("url") else [],
                remediation=f"See {r['url']}" if r.get("url") else ""))
        return findings
