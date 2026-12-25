"""Hadolint: Dockerfile linting. Finds every Dockerfile under the source folder and lints them in one run.
Rules are best practice (pinned tags, COPY vs ADD, USER), so levels map low: error=Medium, warning=Low, rest=Info."""

import json
import logging
import os

from scanners.data_types import Severity
from scanners.exclude import is_excluded
from tools.adapters import register, ToolAdapter

_SKIP = {".git", ".venv", "venv", "node_modules", "__pycache__", "site-packages", "build", "dist"}
_LEVEL = {"error": Severity.MEDIUM, "warning": Severity.LOW}


def find_dockerfiles(root: str):
    out = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in _SKIP]
        out += [os.path.join(d, f) for f in files
                if f == "Dockerfile" or f.startswith("Dockerfile.") or f.lower().endswith(".dockerfile")]
    return out


@register
class HadolintAdapter(ToolAdapter):
    name = "hadolint"
    ok_codes = (0, 1)        # exit 1 = rule violations found
    timeout = 300
    _files = ()

    def applies(self, target):
        exclude_paths = getattr(self.config, "exclude_paths", ()) or ()
        self._files = [f for f in find_dockerfiles(target)
                       if not is_excluded(f, exclude_paths, target)]
        return bool(self._files)

    def build_cmd(self, exe, target, workdir):
        # shortcut: one run, so the Windows command line (32,000 characters) caps the files; batch the runs if this warns
        files, size = [], 0
        for f in self._files:
            size += len(f) + 3
            if size > 24000:
                logging.warning("hadolint: %d of %d Dockerfiles skipped (command line too long)", len(self._files) - len(files), len(self._files))
                break
            files.append(f)
        return [exe, "-f", "json", "--no-color", *files]

    def parse(self, result, workdir):
        findings = []
        for r in json.loads(result.stdout or "[]"):
            findings.append(self.finding(
                f"{r['message'].rstrip('.')} ({r['code']})", _LEVEL.get(r.get("level"), Severity.INFO),
                description=r["message"], file=r["file"], line=r.get("line"), rule_id="hadolint." + r["code"],
                references=[f"https://github.com/hadolint/hadolint/wiki/{r['code']}"]))
        return findings
