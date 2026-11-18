"""`python -m pytest tests` runs every tests/test_*.py script as one test item.

The test files are scripts (module-level asserts, or a `__main__` runner) and are also run directly with
`python tests/<file>.py`. Running each in its own process keeps their module-level patches from leaking into
each other, and a failure shows the script's own traceback.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TIMEOUT = 600


class ScriptFailed(Exception):
    pass


class ScriptFile(pytest.File):
    def collect(self):
        yield ScriptItem.from_parent(self, name=self.path.stem)


class ScriptItem(pytest.Item):
    def runtest(self):
        env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
        r = subprocess.run([sys.executable, str(self.path)], cwd=ROOT, env=env, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=TIMEOUT)
        if r.returncode != 0:
            raise ScriptFailed((r.stdout or "")[-2000:] + (r.stderr or "")[-4000:])

    def repr_failure(self, excinfo, style=None):
        return str(excinfo.value) if isinstance(excinfo.value, ScriptFailed) else super().repr_failure(excinfo, style)

    def reportinfo(self):
        return self.path, 0, f"script {self.name}"


def pytest_pycollect_makemodule(module_path, parent):
    """Replaces pytest's own module collector: importing these scripts in one process would leak their module-level patches."""
    if module_path.name.startswith("test_") and module_path.parent == Path(__file__).parent:
        return ScriptFile.from_parent(parent, path=module_path)
