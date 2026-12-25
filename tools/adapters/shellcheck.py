"""ShellCheck: static analysis for shell scripts (.sh, .bash, .ksh, .dash).
Finds shell scripts under the source folder and lints them in one batched run with `-f json1 -S info`.
Level mapping matches Hadolint: error=Medium, warning=Low, info=Info."""

import json
import logging
import os

from scanners.data_types import Severity
from scanners.exclude import is_excluded
from tools.adapters import register, ToolAdapter

_SKIP = {".git", ".venv", "venv", "node_modules", "__pycache__", "site-packages", "build", "dist", ".tox"}
_EXTS = {".sh", ".bash", ".ksh", ".dash"}
_LEVEL = {"error": Severity.MEDIUM, "warning": Severity.LOW, "info": Severity.INFO}


def find_shell_scripts(root: str):
    out = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in _SKIP]
        for f in files:
            if os.path.splitext(f)[1].lower() in _EXTS:
                out.append(os.path.join(d, f))
    return sorted(out)


@register
class ShellCheckAdapter(ToolAdapter):
    name = "shellcheck"
    ok_codes = (0, 1)        # exit 1 = warnings/errors found
    timeout = 300
    env = {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    _files = ()

    def applies(self, target):
        exclude_paths = getattr(self.config, "exclude_paths", ()) or ()
        self._files = [f for f in find_shell_scripts(target)
                       if not is_excluded(f, exclude_paths, target)]
        return bool(self._files)

    def build_cmd(self, exe, target, workdir):
        files, size = [], 0
        for f in self._files:
            size += len(f) + 3
            if size > 24000:
                logging.warning("shellcheck: %d of %d scripts skipped (command line too long)",
                                len(self._files) - len(files), len(self._files))
                break
            files.append(f)
        return [exe, "-f", "json1", "-S", "info", *files]

    def parse(self, result, workdir):
        raw = json.loads(result.stdout or "{}")
        comments = raw.get("comments", raw) if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
        findings = []
        for c in comments:
            if not isinstance(c, dict):
                continue
            code = c.get("code")
            code_str = f"SC{code}" if code is not None else "SC0000"
            msg = str(c.get("message") or "Shell script issue").strip()
            findings.append(self.finding(
                f"{msg.rstrip('.')} ({code_str})",
                _LEVEL.get(str(c.get("level") or "").lower(), Severity.INFO),
                description=msg,
                file=c.get("file"),
                line=c.get("line"),
                rule_id="shellcheck." + code_str,
                references=[f"https://www.shellcheck.net/wiki/{code_str}"] if code is not None else [],
            ))
        return findings
