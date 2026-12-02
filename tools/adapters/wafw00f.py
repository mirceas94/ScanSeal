"""WAFW00F: identifies Web Application Firewalls in front of an HTTP(S) target.
Runs `wafw00f <target> -f json -o <file> --no-colors`. When a WAF is detected, emits an
informational finding noting that active web scans may have findings filtered or blocked."""

import json
import os
from urllib.parse import urlparse

from scanners.data_types import Severity
from tools.adapters import register, ToolAdapter


@register
class Wafw00fAdapter(ToolAdapter):
    name = "wafw00f"
    timeout = 120
    weight = 0.5
    env = {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}

    def applies(self, target):
        return urlparse(target).scheme in ("http", "https")

    def build_cmd(self, exe, target, workdir):
        self._target = target
        self._out = os.path.join(workdir, "wafw00f.json")
        return [exe, target, "-f", "json", "-o", self._out, "--no-colors"]

    def parse(self, result, workdir):
        if not os.path.isfile(self._out):
            return []
        with open(self._out, encoding="utf-8") as fh:
            data = json.load(fh)
        rows = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
        findings = []
        seen = set()
        for row in rows:
            if not isinstance(row, dict) or not row.get("detected"):
                continue
            firewall = str(row.get("firewall") or "Generic").strip()
            manufacturer = str(row.get("manufacturer") or "").strip()
            label = f"{firewall} ({manufacturer})" if manufacturer and manufacturer.lower() not in ("none", "unknown") else firewall
            key = label.lower()
            if key in seen:
                continue
            seen.add(key)
            url = str(row.get("url") or self._target)
            evidence = str(row.get("trigger_url") or "")[:300]
            findings.append(self.finding(
                f"Web Application Firewall detected: {label}", Severity.INFO,
                description=(f"WAFW00F detected {label} protecting {url}. "
                             "Active web scanner probes (ZAP, Nuclei, Dalfox, SQLMap) may be rate-limited or blocked, "
                             "so missing active findings do not guarantee the absence of application flaws."),
                url=url, param="waf", evidence=evidence,
                remediation="If you are authorized to test the underlying application directly, allowlist the scanner IP or test against a staging environment behind the same application build.",
                references=["https://github.com/EnableSecurity/wafw00f"],
                rule_id="wafw00f.detected",
            ))
        return findings
