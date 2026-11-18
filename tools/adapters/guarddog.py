"""GuardDog (DataDog): checks the npm and PyPI packages a project lists for malicious-looking behaviour (install scripts, data theft,
obfuscation, typosquatting), which CVE scanners do not look for. Opt-in: for every package in `requirements.txt` or `package.json`
(folder root only) it downloads the package from pypi.org or npmjs.org, and asks github.com to compare it with its repository.
Package names and versions leave the machine, no source code does. Pinned to 2.10.0 (3.x needs a wheel Windows lacks, see registry).
The rules are heuristics: a hit says "look at this package", never "this package is malicious", so nothing is rated above Medium.
Output: `guarddog <npm|pypi> verify <manifest> --output-format json`, a list of {dependency, version, result:{errors, results}}."""

import json
import os

from scanners.data_types import Severity
from tools.adapters import register, MultiJobAdapter

_MANIFESTS = (("pypi", "requirements.txt"), ("npm", "package.json"))
# these behaviours are what real attacks do; the rest are weak signals (a typosquat-looking name, an odd email domain)
_MEDIUM = {"npm-install-script", "npm-exfiltrate-sensitive-data", "exfiltrate-sensitive-data",
           "npm-exec-base64", "exec-base64", "download-executable"}


def _hits(value):
    """[(message, location, code)] of one rule result: null or {} = no hit, a string = a metadata finding, a list = source matches."""
    if not value:
        return []
    if isinstance(value, str):
        return [(value, "", "")]
    rows = value if isinstance(value, list) else [r for v in value.values() for r in (v if isinstance(v, list) else [v])]
    return [(str(r.get("message") or ""), str(r.get("location") or ""), str(r.get("code") or "").strip())
            if isinstance(r, dict) else (str(r), "", "") for r in rows]


@register
class GuardDogAdapter(MultiJobAdapter):
    name = "guarddog"
    default_on = False                   # downloads packages: explicit opt-in
    timeout = 900
    env = {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}   # GuardDog reads its own rule files with the Windows code page and crashes
    none_found = "no requirements.txt or package.json in the folder root"
    item = "package"
    _job = ("pypi", "requirements.txt")

    def jobs(self, target):
        return [j for j in _MANIFESTS if os.path.isfile(os.path.join(target, j[1]))]

    def retry(self, status):
        return "PermissionError" in status["detail"]     # GuardDog sometimes loses a race with Windows over a locked git file in its temp folder

    def build_cmd(self, exe, target, workdir):
        eco, name = self._job
        return [exe, eco, "verify", os.path.join(target, name), "--output-format", "json"]

    def parse(self, result, workdir):
        text = result.stdout or ""
        start = text.find("[")
        if start < 0:
            return []
        rows, _ = json.JSONDecoder().raw_decode(text[start:])
        manifest = self._job[1]
        findings = []
        for r in rows:
            res = r.get("result") or {}
            pkg, ver = r.get("dependency", ""), r.get("version") or ""
            if not res or res.get("errors"):
                self._errored += 1
            for rule, value in (res.get("results") or {}).items():
                hits = _hits(value)
                if not hits:
                    continue
                msg, _, snippet = hits[0]
                where = "; ".join(h[1] for h in hits[:3] if h[1])
                f = self.finding(
                    f"Suspicious package: {pkg} ({rule})", Severity.MEDIUM if rule in _MEDIUM else Severity.LOW, file=manifest,
                    description=f"{msg or rule}" + (f" Found in {where}." if where else "") + " GuardDog rules are heuristics and give false alarms.",
                    evidence=(snippet or msg)[:300],
                    remediation=f"Check {pkg} {ver} before you rely on it. If you do not expect this behaviour, remove it and rotate any secret on a machine that installed it.",
                    references=["https://github.com/DataDog/guarddog"], rule_id="guarddog." + rule)
                f.location = f"{manifest} -> {pkg}@{ver}"       # the dependency location format; the rule id keeps it apart from CVE findings
                findings.append(f)
        return findings
