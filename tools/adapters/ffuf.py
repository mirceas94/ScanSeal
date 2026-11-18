"""ffuf: wordlist content discovery on a web target. Active (sends many requests): off in Quick,
covered by the authorization gate. Reads `-of json` output from the work dir."""

import json
import os
from urllib.parse import urlsplit, urlunsplit

from tools.adapters import register
from tools.adapters.discovery import HIT_CODES, WORDLIST, DiscoveryAdapter


@register
class FfufAdapter(DiscoveryAdapter):
    name = "ffuf"

    def build_cmd(self, exe, target, workdir):
        self._out = os.path.join(workdir, "ffuf.json")
        u = urlsplit(target)          # a query string or fragment would swallow the FUZZ marker
        base = urlunsplit((u.scheme, u.netloc, u.path.rstrip("/"), "", ""))
        return [exe, "-u", base + "/FUZZ", "-w", WORDLIST, "-ac", "-s", "-noninteractive",
                "-mc", ",".join(map(str, HIT_CODES)), "-t", "20", "-rate", "50", "-timeout", "5",
                "-maxtime", str(int(self.timeout) - 30), "-o", self._out, "-of", "json"]

    def parse(self, result, workdir):
        if not os.path.exists(self._out):
            return []
        with open(self._out, encoding="utf-8") as fh:
            data = json.load(fh)
        return [self.hit(r["url"], r["status"], r.get("length", 0)) for r in data.get("results", [])]
