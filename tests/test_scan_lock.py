"""PR3 (4.0-PR3): Cross-process ScanLock tests (in-process, cross-thread, cross-process, crash recovery, JobManager/Refresher)."""
import os
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend.databases import RefreshError, Refresher
from backend.jobs import JobManager, ScanBusy
from backend.scan_lock import ScanLock, ScanLockBusy
from scanners.scan_config import ScanConfig


def _unique_name() -> str:
    return f"Local\\ScanSeal.TestLock.{uuid.uuid4().hex}"


def test_in_process_and_cross_thread_release():
    name = _unique_name()
    lock1 = ScanLock(name=name)
    lock1.acquire()
    try:
        try:
            ScanLock(name=name).acquire()
            raise AssertionError("second acquire in same process must fail")
        except ScanLockBusy:
            pass

        # Release from a DIFFERENT worker thread (as JobManager._run / Refresher._work do)
        err = []

        def worker():
            try:
                lock1.release()
            except Exception as e:
                err.append(e)

        t = threading.Thread(target=worker)
        t.start()
        t.join(timeout=5)
        assert not err, err

        # Re-acquire succeeds immediately
        with ScanLock(name=name):
            pass
    finally:
        lock1.release()


def test_cross_process_lock_and_crash_recovery():
    name = _unique_name()
    script = (
        "import sys, time\n"
        "from backend.scan_lock import ScanLock\n"
        f"lock = ScanLock(name={name!r})\n"
        "lock.acquire()\n"
        "print('LOCKED', flush=True)\n"
        "time.sleep(30)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        cwd=os.path.join(os.path.dirname(__file__), ".."),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        line = proc.stdout.readline().strip()
        assert line == "LOCKED", f"child did not acquire lock: {line!r} err={proc.stderr.read()!r}"

        # Parent cannot acquire while child holds it
        try:
            ScanLock(name=name).acquire()
            raise AssertionError("parent acquired lock held by child process")
        except ScanLockBusy:
            pass

        # Hard-kill child (simulates crash / Task Manager kill); OS must release mutex automatically
        proc.kill()
        proc.wait(timeout=5)

        deadline = time.time() + 3.0
        acquired = False
        while time.time() < deadline:
            try:
                with ScanLock(name=name):
                    acquired = True
                break
            except ScanLockBusy:
                time.sleep(0.05)
        assert acquired, "lock was not released after child process died"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_job_manager_and_refresher_respect_external_lock():
    name = _unique_name()
    with tempfile.TemporaryDirectory() as d:
        with ScanLock(name=name):
            jm = JobManager(history_db=Path(d) / "h.db", output_dir=Path(d) / "out", lock_name=name)
            try:
                jm.start(ScanConfig(source_path=d, profile="quick"))
                raise AssertionError("JobManager started while lock was held")
            except ScanBusy:
                pass

            import backend.databases as db_mod
            real_resolve = db_mod.resolve
            db_mod.resolve = lambda spec: "/bin/trivy" if spec.name == "trivy" else None
            try:
                ref = Refresher(lock_name=name)
                try:
                    ref.start(["trivy"])
                    raise AssertionError("Refresher started while lock was held")
                except RefreshError as e:
                    assert e.status == 409
            finally:
                db_mod.resolve = real_resolve


if __name__ == "__main__":
    for n, fn in list(globals().items()):
        if n.startswith("test_"):
            fn()
    print("all ok")
