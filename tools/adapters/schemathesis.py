"""Schemathesis: fuzzes the API from the OpenAPI definition given to the scan (ScanConfig.api_spec) and reports where the API breaks its
own contract or fails on odd input. Opt-in and active (sends many generated requests): the consent gate covers it like the other
attack tools. Runs only when a definition was given.
Safety: every request goes to the scan target (`--url`), whatever hosts the definition's `servers` names. Only GET, HEAD and OPTIONS are
fuzzed unless the profile is Deep, because POST, PUT, PATCH and DELETE with generated data change or delete data. No stateful phase
(it chains calls). The run is capped (examples, failures, request timeout, request rate, and the adapter's own timeout) and keeps no
`.hypothesis` database.
Output: a JUnit file; one finding per check code and operation. Server errors (5xx) are Medium; contract problems are Low."""

import os
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

from scanners.data_types import Severity
from tools.adapters import register, ToolAdapter

_CHECK = re.compile(r"^- (ST\d+) (.+)$", re.M)
_SERVER_ERROR = re.compile(r"server error|5xx|crash", re.I)
_SAFE_METHODS = "^(GET|HEAD|OPTIONS)$"


@register
class SchemathesisAdapter(ToolAdapter):
    name = "schemathesis"
    default_on = False                   # sends many requests and can change data on a non-read-only API: explicit opt-in
    ok_codes = (0, 1)                    # 1 = failures found; 2 = the run itself broke
    env = {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    uses_header_auth = True

    @property
    def deep(self):
        return getattr(self.config, "profile", "standard") == "deep"

    @property
    def timeout(self):
        return 1800 if self.deep else 600

    def applies(self, target):
        return bool((getattr(self.config, "api_spec", "") or "").strip())

    def build_cmd(self, exe, target, workdir):
        self.cwd = workdir               # tools write helper folders into the working directory
        self._xml = os.path.join(workdir, "schemathesis.xml")
        self._target = target
        cmd = [exe, "run", self.config.api_spec.strip(), "--url", target, "--phases", "examples,coverage,fuzzing",
               "--max-examples", "100" if self.deep else "25", "--max-failures", "100",     # not --max-time: it is a budget the run fills
               "--request-timeout", "10", "--rate-limit", "20/s", "--workers", "1", "--generation-database", "none", "--no-color",
               "--report", "junit", "--report-junit-path", self._xml]
        if not self.deep:
            cmd += ["--include-method-regex", _SAFE_METHODS]
        header = self._auth_header()
        if header:
            cmd += ["-H", header]
        return cmd

    def parse(self, result, workdir):
        if not os.path.isfile(self._xml):
            if result.returncode == 1:
                raise RuntimeError("Schemathesis found failures but wrote no report")
            return []
        u = urlsplit(self._target)
        origin = f"{u.scheme}://{u.netloc}"
        found = {}
        for case in ET.parse(self._xml).getroot().iter("testcase"):
            op = case.get("name") or ""
            path = op.split(" ", 1)[1] if " " in op else op
            for fail in case.findall("failure"):
                text = fail.text or ""
                for code, title in _CHECK.findall(text):
                    if (code, op) in found:
                        continue
                    sev = Severity.MEDIUM if _SERVER_ERROR.search(title) else Severity.LOW
                    repro = re.search(r"Reproduce with:\s*(.+)", text, re.S)
                    f = self.finding(
                        f"API fuzzing: {title} ({code})", sev, url=origin + path,
                        description=f"{op}: {title}. Schemathesis sent requests generated from the API definition and the response broke it.",
                        evidence=(repro.group(1).strip() if repro else text.strip())[:300],
                        remediation="Make the API answer as its definition says, and reject invalid input with a 4xx instead of accepting it or failing with a 5xx.",
                        references=["https://schemathesis.readthedocs.io/en/stable/reference/checks/"], rule_id=f"schemathesis.{code}")
                    found[(code, op)] = f
        return list(found.values())
