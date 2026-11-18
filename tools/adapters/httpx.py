"""httpx (ProjectDiscovery): one request that fingerprints web server and technologies.
Passive-level (single GET), so it also runs in Quick. Reads `-json` output from the work dir."""

import json
import os

from tools.adapters import register
from tools.adapters.fingerprint import FingerprintAdapter


@register
class HttpxAdapter(FingerprintAdapter):
    name = "httpx"

    def build_cmd(self, exe, target, workdir):
        self._out = os.path.join(workdir, "httpx.jsonl")
        return [exe, "-u", target, "-td", "-title", "-server", "-json", "-silent", "-nc", "-duc",
                "-timeout", "5", "-retries", "0", "-o", self._out]

    def parse(self, result, workdir):
        if not os.path.exists(self._out):
            return []
        findings = []
        with open(self._out, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                d = json.loads(line)
                if d.get("failed"):
                    continue
                techs = [t.replace(":", " ") for t in d.get("tech") or []]
                if d.get("webserver"):
                    techs.append(d["webserver"])
                f = self.tech_finding(d["url"], techs)
                if f:
                    findings.append(f)
        return findings
