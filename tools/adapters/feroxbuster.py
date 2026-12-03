"""feroxbuster: recursive content discovery on a web target. Active (sends many requests): off in Quick,
covered by the authorization gate. Reads `--json` output from the work dir."""

import json
import os

from tools.adapters import register
from tools.adapters.discovery import HIT_CODES, WORDLIST, DiscoveryAdapter


@register
class FeroxbusterAdapter(DiscoveryAdapter):
    name = "feroxbuster"
    min_profile = "deep"     # recursive discovery on same wordlist as ffuf: Standard runs flat ffuf, Deep adds recursive feroxbuster

    def build_cmd(self, exe, target, workdir):
        self._out = os.path.join(workdir, "ferox.jsonl")
        return [exe, "-u", target, "-w", WORDLIST, "--json", "-o", self._out, "--silent", "--no-state",
                "-d", "3" if self.deep else "2", "-t", "20", "--rate-limit", "50", "--timeout", "5",
                "--time-limit", f"{int(self.timeout) - 30}s", "-s", *map(str, HIT_CODES)]

    def parse(self, result, workdir):
        if not os.path.exists(self._out):
            return []
        findings, seen = [], set()
        with open(self._out, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                d = json.loads(line)
                if d.get("type") != "response" or d["url"] in seen:
                    continue
                seen.add(d["url"])
                findings.append(self.hit(d["url"], d["status"], d.get("content_length", 0)))
        return findings
