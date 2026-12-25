"""ffuf: wordlist content discovery on a web target. Active (sends many requests): off in Quick,
covered by the authorization gate. Reads `-of json` output from the work dir."""

import json
import os
from urllib.parse import urlsplit, urlunsplit

from tools.adapters import register
from tools.adapters.discovery import HIT_CODES, WORDLIST, DiscoveryAdapter, wordlist_for


@register
class FfufAdapter(DiscoveryAdapter):
    name = "ffuf"
    uses_header_auth = True

    def build_cmd(self, exe, target, workdir):
        self._out = os.path.join(workdir, "ffuf.json")
        u = urlsplit(target)          # a query string or fragment would swallow the FUZZ marker
        base = urlunsplit((u.scheme, u.netloc, u.path.rstrip("/"), "", ""))
        header = self._auth_header()
        wordlist = WORDLIST
        extra = []
        if header:
            cfg_path = os.path.join(workdir, "ffuf.conf")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                fh.write(f"[http]\nheaders = [{json.dumps(header, ensure_ascii=False)}]\nfollowredirects = false\n")
            extra = ["-config", cfg_path]
            wordlist = wordlist_for(workdir, self._auth_logout_regex())
        budget = max(30, self.effective_timeout() - 30)
        return [exe, "-u", base + "/FUZZ", "-w", wordlist, "-ac", "-s", "-noninteractive",
                "-mc", ",".join(map(str, HIT_CODES)), "-t", "20", "-rate", "50", "-timeout", "5",
                "-maxtime", str(budget), "-o", self._out, "-of", "json", *extra]

    def parse(self, result, workdir):
        if not os.path.exists(self._out):
            return []
        with open(self._out, encoding="utf-8") as fh:
            data = json.load(fh)
        return [self.hit(r["url"], r["status"], r.get("length", 0)) for r in data.get("results", [])]
