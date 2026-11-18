"""Plan 8.1: killing the app (no graceful close) must not leave its children running. Windows only."""

import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PARENT = textwrap.dedent("""
    import subprocess, sys, time
    sys.path.insert(0, {root!r})
    if {use_job}:
        from backend.jobobject import kill_children_on_exit
        assert kill_children_on_exit()
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    print(child.pid, flush=True)
    time.sleep(120)
""")


def _alive(pid: int) -> bool:
    out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout
    return str(pid) in out


def _run_and_kill_parent(use_job: bool) -> int:
    parent = subprocess.Popen([sys.executable, "-c", PARENT.format(root=str(ROOT), use_job=use_job)],
                              stdout=subprocess.PIPE, text=True)
    try:
        child_pid = int(parent.stdout.readline())
        assert _alive(child_pid)
        parent.kill()           # TerminateProcess on the parent only: no atexit, no taskkill /T, like Task Manager
        parent.wait(10)
    finally:
        if parent.poll() is None:
            parent.kill()
    return child_pid


def _wait_dead(pid: int, timeout: float = 10.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if not _alive(pid):
            return True
        time.sleep(0.2)
    return False


def test_child_dies_when_parent_is_killed():
    pid = _run_and_kill_parent(use_job=True)
    assert _wait_dead(pid), "the child survived its killed parent: the Job Object did not take effect"


def test_without_the_job_the_child_survives():
    """Control: proves the test above can fail (without the job the orphan keeps running)."""
    pid = _run_and_kill_parent(use_job=False)
    try:
        assert not _wait_dead(pid, timeout=2.0)
    finally:
        subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True)


def test_second_call_is_a_no_op_and_returns_true():
    code = ("import sys; sys.path.insert(0, %r)\n"
            "from backend.jobobject import kill_children_on_exit as k\n"
            "assert k() and k()\n" % str(ROOT))
    assert subprocess.run([sys.executable, "-c", code], timeout=30).returncode == 0


if __name__ == "__main__":      # a script, like the other tests (see conftest.py)
    if os.name != "nt":
        print("skipped: Job Objects are Windows only (Linux is plan 8.2)")
        sys.exit(0)
    for t in (test_child_dies_when_parent_is_killed, test_without_the_job_the_child_survives,
              test_second_call_is_a_no_op_and_returns_true):
        t()
        print("ok", t.__name__)
