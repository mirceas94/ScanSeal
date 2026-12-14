"""SQLMap: SQL injection detection. Active and intrusive: it only runs when switched on explicitly
(ScanConfig.tools["sqlmap"]=True; never part of a default scan) and is covered by the authorization gate.

Detection only. The command is fixed to the safe end of SQLMap's range and has no way to go further:
  level 1 (2 in Deep), risk 1 always (risk 2-3 add OR/heavy payloads that can modify data),
  techniques B,E,U,T (no stacked queries: they can run UPDATE/DROP), one thread, no tamper scripts,
  and none of the data/OS flags (--dump, --passwords, --sql-shell, --os-*, --file-*).
Output is read from stdout; each (URL, parameter) becomes one finding."""

import os
import re
from urllib.parse import urlsplit, urlunsplit

from scanners.data_types import Severity
from tools.adapters import register, ToolAdapter
from tools.adapters.crawl import url_file

# --batch alone answers Y to prompts that undo the limits below, so the answers are explicit (key = text in the prompt):
#   skip further tests -> N: keep testing the other crawled URLs after the first hit
#   extending provided -> N: do NOT widen the tests beyond the given level/risk once a DBMS is guessed
#   exploit this SQL injection -> N: detection only
_ANSWERS = "skip further tests=N,extending provided=N,exploit this SQL injection=N"
_TESTING = re.compile(r"testing URL '([^']+)'")
_PARAM = re.compile(r"^Parameter: (.+?) \((\w+)\)\s*$")
_FIELD = re.compile(r"^\s+(Type|Title|Payload): (.*)$")


@register
class SqlmapAdapter(ToolAdapter):
    name = "sqlmap"
    default_on = False       # explicit opt-in only
    weight = 2.0
    uses_header_auth = True

    @property
    def deep(self):
        return getattr(self.config, "profile", "standard") == "deep"

    @property
    def timeout(self):
        return 2400 if self.deep else 900

    def applies(self, target):
        self._target = target  # single-URL runs print no "testing URL" line, so parse() needs it
        return True

    def build_cmd(self, exe, target, workdir):
        urls = url_file(self.config, target, workdir, "urls.txt", params_only=True)   # Katana's pages: no second crawl
        cmd = [exe, *(["-m", urls] if urls else ["-u", target, "--crawl", "2" if self.deep else "1"]), "--batch", "--disable-coloring",
               "--flush-session", "--output-dir", os.path.join(workdir, "out"),
               "--level", "2" if self.deep else "1", "--risk", "1", "--technique", "BEUT",
               "--threads", "1", "--timeout", "5", "--retries", "0",
               "--answers", _ANSWERS]
        header = self._auth_header()
        if header:
            cfg_path = os.path.join(workdir, "sqlmap.conf")
            safe_hdr = header.replace("%", "%%")  # configparser interpolation escape
            with open(cfg_path, "w", encoding="utf-8") as fh:
                fh.write(f"[Target]\n\n[Request]\nheaders = {safe_hdr}\nignoreRedirects = True\n")
            cmd += ["-c", cfg_path]
        return cmd

    def parse(self, result, workdir):
        if "Traceback (most recent call last)" in result.stdout:
            raise ValueError("sqlmap crashed: " + result.stdout.strip().splitlines()[-1])
        found, url, block = {}, getattr(self, "_target", None), None
        for line in result.stdout.splitlines():
            m = _TESTING.search(line)
            if m:
                url = m.group(1)
                continue
            m = _PARAM.match(line)
            if m:
                block = found.setdefault((url, m.group(1), m.group(2)), [])
                continue
            if line.startswith("---"):
                block = None
                continue
            m = _FIELD.match(line)
            if m and block is not None:
                if m.group(1) == "Type":
                    block.append({"type": m.group(2)})
                elif block:
                    block[-1][m.group(1).lower()] = m.group(2)
        findings = []
        for (url, param, method), techs in found.items():
            u = urlsplit(url or "")
            kinds = ", ".join(t["type"] for t in techs)
            findings.append(self.finding(
                "SQL injection", Severity.HIGH, url=urlunsplit((u.scheme, u.netloc, u.path, "", "")), param=param,
                cwe=[89], description=f"The {method} parameter '{param}' is injectable ({kinds}).",
                evidence=f"{techs[0].get('title', '')}: {techs[0].get('payload', '')}"[:300],
                remediation="Use parameterised queries / prepared statements for every database call; never build SQL by concatenating input.",
                rule_id="sqlmap.sqli"))
        return findings
