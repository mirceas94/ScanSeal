"""OSV-Scanner: lockfile vulnerabilities from the OSV database, a second opinion next to Trivy, Grype and pip-audit.
It also reports known-malicious packages (OSV ids `MAL-...`), which CVE scanners miss.
Runs `osv-scanner scan source -r --no-resolve --format json <dir>`: without --no-resolve it guesses the versions of packages a
requirements.txt does not pin (it reported bottle 0.9.8 and h11 0.9.0 as Critical for an app that ships newer ones). This tool asks osv.dev for the packages it finds (names and versions only,
never source code), so it is opt-in; the Tools screen says so. Findings carry the CVE aliases, so the normalizer merges them with
Trivy's and Grype's for the same package."""

import json
import os

from tools.adapters import register, ToolAdapter, severity_from
from scanners.data_types import Severity


def _fixed(vuln, pkg):
    """Fixed versions the advisory lists for this package."""
    out = []
    for a in vuln.get("affected") or []:
        if (a.get("package") or {}).get("name") != pkg:
            continue
        for rng in a.get("ranges") or []:
            out += [e["fixed"] for e in rng.get("events") or [] if e.get("fixed")]
    return list(dict.fromkeys(out))


def _severity(vuln, group_score):
    if vuln["id"].startswith("MAL-"):
        return Severity.HIGH            # a package built to do harm is never "Medium"
    named = (vuln.get("database_specific") or {}).get("severity")
    if named:
        return severity_from(named)
    try:
        score = float(group_score)
    except (TypeError, ValueError):
        return Severity.MEDIUM          # no rating at all: not played down
    return Severity.CRITICAL if score >= 9 else Severity.HIGH if score >= 7 else Severity.MEDIUM if score >= 4 else Severity.LOW


@register
class OsvAdapter(ToolAdapter):
    name = "osv-scanner"
    default_on = False                   # contacts osv.dev: explicit opt-in
    ok_codes = (0, 1, 128)               # 1 = vulnerabilities found, 128 = no packages found
    timeout = 600

    def build_cmd(self, exe, target, workdir):
        self._root = target
        return [exe, "scan", "source", "-r", "--no-resolve", "--format", "json", target]

    def parse(self, result, workdir):
        if not (result.stdout or "").strip():
            return []
        root = getattr(self, "_root", "")
        findings = []
        for res in json.loads(result.stdout).get("results") or []:
            src = (res.get("source") or {}).get("path") or ""
            try:
                manifest = os.path.relpath(src, root) if root and os.path.isabs(src) else src
            except ValueError:           # another drive
                manifest = src
            for p in res.get("packages") or []:
                pkg, ver = p["package"]["name"], p["package"].get("version", "")
                scores = {i: g.get("max_severity") for g in p.get("groups") or [] for i in g.get("ids") or []}
                for v in p.get("vulnerabilities") or []:
                    ids = [v["id"], *(a for a in v.get("aliases") or [] if a != v["id"])]
                    fixes = _fixed(v, pkg)
                    mal = v["id"].startswith("MAL-")
                    text = (v.get("summary") or v.get("details") or "")[:300]
                    findings.append(self.finding(
                        "", _severity(v, scores.get(v["id"])), package=pkg, version=ver, manifest=manifest.replace("\\", "/"),
                        vuln_ids=ids,
                        description=("Known malicious package. " if mal else "") + (text or f"{pkg} {ver} is affected by {v['id']}"),
                        remediation=("Remove this package and rotate any secret it could have read" if mal else
                                     f"Upgrade {pkg} to {', '.join(fixes)}" if fixes else "No fixed version published yet"),
                        evidence=f"Installed {ver}; fixed in {', '.join(fixes) or 'no fix available'}",
                        references=[r["url"] for r in v.get("references") or [] if r.get("url")][:5],
                        rule_id="osv." + v["id"]))
        return findings
