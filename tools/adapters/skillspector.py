"""SkillSpector (NVIDIA): scans AI agent skills for prompt injection, data theft, tool misuse and supply-chain tricks. It runs only on
folders that hold a `SKILL.md` (the tool refuses a folder without one): the scan root, or a folder up to 3 levels below it, at most 8.
Static checks only, always: `--no-llm`, and every provider key is blanked in its environment, so no AI model is ever called.
Its live OSV.dev lookup for known-vulnerable packages cannot be switched off by a flag; `SKILLSPECTOR_OSV_TIMEOUT=0` gives it no time,
and it then answers from its built-in list (checked on a real run: the report's wording changes to "static fallback database").
The scanned folder is untrusted and only read. Windows refuses `--output`, so the JSON report is read from stdout.
Exit 0 = risk 50 or lower, 1 = higher, 2 = error."""

import json
import os

from scanners.exclude import is_excluded
from tools.adapters import register, MultiJobAdapter, severity_from

_SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__"}
_KEYS = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ANTHROPIC_PROXY_API_KEY", "NVIDIA_INFERENCE_KEY", "AZURE_OPENAI_API_KEY",
         "SKILLSPECTOR_COMPAT_API_KEY", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE",
         "GOOGLE_CLOUD_PROJECT", "GOOGLE_APPLICATION_CREDENTIALS", "SKILLSPECTOR_PROVIDER")
MAX_SKILLS, MAX_DEPTH = 8, 3


def skill_dirs(root: str) -> list:
    """Folders under root that hold a SKILL.md, the root first; not inside .git, node_modules or a venv."""
    out, base = [], root.rstrip("\\/").count(os.sep)
    for d, names, files in os.walk(root):
        names[:] = [n for n in names if n not in _SKIP and not n.startswith(".")]
        if "SKILL.md" in files:
            out.append(d)
        if d.count(os.sep) - base >= MAX_DEPTH:
            names[:] = []
        if len(out) >= MAX_SKILLS:
            break
    return out[:MAX_SKILLS]


@register
class SkillSpectorAdapter(MultiJobAdapter):
    name = "skillspector"
    default_on = False                   # off by default: most folders hold no skills, and it is a heavy install
    ok_codes = (0, 1)
    timeout = 600
    env = {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "SKILLSPECTOR_OSV_TIMEOUT": "0", **{k: "" for k in _KEYS}}
    none_found = "no SKILL.md in the folder"
    item = "skill"

    def jobs(self, target):
        exclude_paths = getattr(self.config, "exclude_paths", ()) or ()
        out = []
        for d in skill_dirs(target):
            if is_excluded(d, exclude_paths, target):
                continue
            if is_excluded(os.path.join(d, "SKILL.md"), exclude_paths, target):
                continue
            out.append(d)
        return out

    def build_cmd(self, exe, target, workdir):
        return [exe, "scan", self._job, "--no-llm", "--format", "json"]

    def parse(self, result, workdir):
        text = result.stdout or ""
        start = text.find("{")
        if start < 0:
            self._errored += 1
            err = (result.stderr or text).strip()
            if err and not self._error_detail:
                self._error_detail = err[-240:]
            return []
        report, _ = json.JSONDecoder().raw_decode(text[start:])
        if not report.get("execution_successful", True):
            self._errored += 1
            err = str(report.get("error") or result.stderr or "").strip()
            if err and not self._error_detail:
                self._error_detail = err[-240:]
        findings = []
        for i in report.get("issues") or []:
            loc = i.get("location") or {}
            path = os.path.join(self._job, loc["file"]) if loc.get("file") else None
            findings.append(self.finding(
                (i.get("pattern") or i.get("id") or "Skill issue")[:160], severity_from(i.get("severity")),
                description=i.get("explanation") or i.get("pattern") or "", file=path, line=loc.get("start_line"),
                evidence=(i.get("finding") or "")[:300], remediation=i.get("remediation") or "",
                rule_id="skillspector." + str(i.get("id") or "issue")))
        return findings
