"""Dalfox: XSS scanner (v3). Active (sends payloads): off in Quick, covered by the authorization gate.
Blind-XSS callbacks (-b / --blind-oob) are never enabled: they would send probe data to a third-party server.
With Katana's crawled URLs that have parameters (tools/adapters/crawl.py) it scans those too; without, the target URL only."""

import json
import os
from urllib.parse import urlsplit, urlunsplit

from scanners.data_types import Severity
from tools.adapters import register, ToolAdapter, severity_from
from tools.adapters.crawl import url_file


@register
class DalfoxAdapter(ToolAdapter):
    name = "dalfox"
    min_profile = "deep"     # specialized deep XSS fuzzer on top of ZAP active XSS + Nuclei XSS templates
    ok_codes = (0, 1)        # exit 1 = vulnerabilities found
    uses_header_auth = True

    @property
    def deep(self):
        return getattr(self.config, "profile", "standard") == "deep"

    @property
    def timeout(self):
        return 3600 if self.deep else 900

    def build_cmd(self, exe, target, workdir):
        self._out = os.path.join(workdir, "dalfox.json")
        urls = url_file(self.config, target, workdir, "urls.txt", params_only=True)
        budget = max(30, self.effective_timeout() - 60)
        cmd = [exe, "scan", *(["-i", "file", urls] if urls else [target]), "-f", "json", "-o", self._out, "-S", "--no-color", "--timeout", "5",
               "--workers", "10", "--rate-limit", "50", "--scan-timeout", str(budget)]
        if self.deep:
            cmd += ["--deep-scan"]
        header = self._auth_header()
        if header:
            cmd += ["-H", header]
        return cmd

    def parse(self, result, workdir):
        if not os.path.exists(self._out) or not os.path.getsize(self._out):
            return []
        with open(self._out, encoding="utf-8") as fh:
            data = json.load(fh)
        findings = []
        for f in data.get("findings", []):
            u = urlsplit(f["data"])
            url = urlunsplit((u.scheme, u.netloc, u.path, "", ""))  # payload lives in the query: keep it out of the location
            confirmed = f.get("type") == "V"
            title = "Cross-site scripting (XSS)" if confirmed else "Input reflected in response (possible XSS)"
            findings.append(self.finding(
                title, severity_from(f.get("severity"), Severity.MEDIUM) if confirmed else Severity.LOW,
                description=f.get("message_str") or title, url=url, param=f.get("param"), cwe=[79],
                evidence=f"{f.get('method', 'GET')} {f.get('param')}={f.get('payload', '')}"[:300],
                remediation="Encode untrusted input for the output context (HTML, attribute, JS) and add a Content-Security-Policy.",
                rule_id="dalfox." + str(f.get("detection_method") or "xss")))
        return findings
