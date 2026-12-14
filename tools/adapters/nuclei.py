"""Nuclei: template-based CVE / exposure / misconfiguration scanning of a web target.
Active tool (sends probe requests): off in the Quick profile, covered by the authorization gate.
Reads `nuclei -jsonl` output from a file in the work dir."""

import json
import os

from tools.adapters import register, ToolAdapter, ToolError, severity_from
from tools.adapters.crawl import url_file

# Standard: focused tag set (fast). Deep: every template except the destructive/noisy tags below.
_STANDARD_TAGS = "exposure,misconfig,cve,takeover,default-login,tech"
_NEVER = "dos,fuzz,bruteforce,intrusive"


def has_templates() -> bool:
    """Nuclei keeps its templates in ~/nuclei-templates. They are downloaded only by the database refresh, never during a
    scan, so a clean install has none and nuclei stops with "no templates provided"."""
    try:
        for _, _, files in os.walk(os.path.join(os.path.expanduser("~"), "nuclei-templates")):
            if any(f.endswith(".yaml") for f in files):
                return True
    except OSError:
        pass
    return False


@register
class NucleiAdapter(ToolAdapter):
    name = "nuclei"
    weight = 2.0
    uses_header_auth = True

    @property
    def timeout(self):  # whole run; a timeout reports status 'timeout' (partial results are not kept)
        return 3600 if getattr(self.config, "profile", "standard") == "deep" else 900

    def build_cmd(self, exe, target, workdir):
        if not has_templates():
            raise ToolError("Nuclei has no templates yet. Download them under Tools → Databases and templates → Refresh, then scan again.")
        deep = getattr(self.config, "profile", "standard") == "deep"
        self._out = os.path.join(workdir, "nuclei.jsonl")
        urls = url_file(self.config, target, workdir, "urls.txt")      # the target plus Katana's pages, when it ran
        cmd = [exe, *(["-l", urls] if urls else ["-u", target]), "-jsonl", "-o", self._out, "-silent", "-no-color", "-disable-update-check",
               "-omit-raw", "-ni",                      # -ni: no third-party OAST (interactsh) server
               "-severity", "info,low,medium,high,critical" if deep else "low,medium,high,critical",
               "-etags", _NEVER, "-rl", "100", "-c", "25", "-timeout", "5", "-retries", "0", "-mhe", "10"]
        if not deep:
            cmd += ["-tags", _STANDARD_TAGS]
        header = self._auth_header()
        if header:
            cfg_path = os.path.join(workdir, "nuclei-auth.yaml")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                fh.write(f"header:\n  - {json.dumps(header)}\nfollow-host-redirects: true\n")
            cmd += ["-config", cfg_path]
        return cmd

    def parse(self, result, workdir):
        if not os.path.exists(self._out):  # nuclei writes the file only when something matched
            return []
        findings = []
        with open(self._out, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                d = json.loads(line)
                info, cls = d.get("info", {}), d.get("info", {}).get("classification") or {}
                title = info.get("name", d["template-id"])
                if d.get("matcher-name"):
                    title += f" ({d['matcher-name']})"
                refs = info.get("reference") or []
                findings.append(self.finding(
                    title, severity_from(info.get("severity"), severity_from("info")),
                    description=(info.get("description") or title).strip(), url=d.get("matched-at") or d.get("url"),
                    cwe=cls.get("cwe-id") or [], vuln_ids=cls.get("cve-id") or [], cvss=cls.get("cvss-score") or None,
                    evidence=", ".join(d.get("extracted-results") or [])[:300], remediation=info.get("remediation") or "",
                    references=[refs] if isinstance(refs, str) else refs, rule_id="nuclei." + d["template-id"]))
        return findings
