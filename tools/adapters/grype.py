"""Grype: vulnerability matching for the packages in a source folder (complements Trivy).
Runs `grype dir:<path> -o json`; Grype builds the SBOM itself. Exporting an SBOM (Syft,
CycloneDX) belongs to the reporting phase, not to scanning."""

import json

from tools.adapters import register, ToolAdapter, severity_from


def _cvss(vuln, related):
    """Highest CVSS v3+ base score on the vulnerability or its related CVEs, else any version."""
    scores = [(c.get("version", ""), c["metrics"]["baseScore"])
              for v in [vuln, *related] for c in (v.get("cvss") or []) if c.get("metrics")]
    v3 = [s for ver, s in scores if ver.startswith(("3", "4"))]
    return max(v3 or [s for _, s in scores], default=None)


@register
class GrypeAdapter(ToolAdapter):
    name = "grype"
    min_profile = "standard"  # second CVE engine complementing fast Trivy + pip-audit + npm audit in Quick
    timeout = 900            # first run downloads the vulnerability database

    def build_cmd(self, exe, target, workdir):
        return [exe, f"dir:{target}", "-o", "json", "-q"]

    def parse(self, result, workdir):
        findings = []
        for m in json.loads(result.stdout).get("matches", []):
            v, art = m["vulnerability"], m["artifact"]
            related = m.get("relatedVulnerabilities") or []
            ids = [v["id"]] + [r["id"] for r in related if r["id"] != v["id"]]
            cwes = [c["cwe"] for c in (v.get("cwes") or [])]
            fixes = (v.get("fix") or {}).get("versions") or []
            path = ((art.get("locations") or [{}])[0].get("path") or "").lstrip("/\\")
            findings.append(self.finding(
                "", severity_from(v.get("severity")), package=art["name"], version=art["version"],
                manifest=path, vuln_ids=ids, cwe=cwes, cvss=_cvss(v, related),
                description=(v.get("description") or "")[:300] or f"{art['name']} {art['version']} is affected by {v['id']}",
                remediation=f"Upgrade {art['name']} to {', '.join(fixes)}" if fixes else "No fixed version published yet",
                evidence=f"Installed {art['version']}; fixed in {', '.join(fixes) or 'no fix available'}",
                references=[v["dataSource"]] if v.get("dataSource") else [], rule_id="grype." + v["id"]))
        return findings
