"""feroxbuster: recursive content discovery on a web target. Active (sends many requests): off in Quick,
covered by the authorization gate. Reads `--json` output from the work dir."""

import json
import os

from tools.adapters import register
from tools.adapters.discovery import HIT_CODES, WORDLIST, DiscoveryAdapter, wordlist_for


@register
class FeroxbusterAdapter(DiscoveryAdapter):
    name = "feroxbuster"
    min_profile = "deep"     # recursive discovery on same wordlist as ffuf: Standard runs flat ffuf, Deep adds recursive feroxbuster
    uses_header_auth = True

    def build_cmd(self, exe, target, workdir):
        self._out = os.path.join(workdir, "ferox.jsonl")
        pair = self._auth_header_pair()
        wordlist = WORDLIST
        if pair:
            self.cwd = workdir
            logout_rx = self._auth_logout_regex()
            cfg_path = os.path.join(workdir, "ferox-config.toml")
            lines = [
                f"headers = {{ {json.dumps(pair[0], ensure_ascii=False)} = "
                f"{json.dumps(pair[1], ensure_ascii=False)} }}",
                "redirects = false",
            ]
            if logout_rx:
                lines.append(f"dont_scan = [{json.dumps(logout_rx)}]")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
            wordlist = wordlist_for(workdir, logout_rx)
        else:
            self.cwd = None
        budget = max(30, self.effective_timeout() - 30)
        return [exe, "-u", target, "-w", wordlist, "--json", "-o", self._out, "--silent", "--no-state",
                "-d", "3" if self.deep else "2", "-t", "20", "--rate-limit", "50", "--timeout", "5",
                "--time-limit", f"{budget}s", "-s", *map(str, HIT_CODES)]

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
