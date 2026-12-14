"""
Scan jobs: one background thread per scan, an in-memory event log the WebSocket replays.

Only one scan runs at a time (the ZAP daemon and the tools are shared). A job never keeps its ScanConfig
after the scan starts, so credentials are not reachable from status or event output.
"""

import asyncio
import threading
import time
import uuid
from pathlib import Path
from typing import Dict, List, Optional

from backend.scan_lock import ScanLock, ScanLockBusy
from scanners.events import CancelToken, ScanContext, ScanEvent
from scanners.history import ScanHistory
from scanners.orchestrator import SecurityAgentOrchestrator
from scanners.redact import scrub, scrub_finding_dict

MAX_EVENTS = 20000          # beyond this, progress/log events are dropped; findings and status events are kept
_DROPPABLE = {"progress", "log"}
FINAL_STATES = ("complete", "cancelled", "failed")
KEEP_JOBS = 5               # finished jobs kept in memory (their event logs); older ones are dropped


class ScanBusy(RuntimeError):
    """A scan is already running."""


class Job:
    def __init__(self, job_id: str):
        self.id = job_id
        self.state = "running"          # running | complete | cancelled | failed
        self.error = ""
        self.events: List[dict] = []
        self.severity: Dict[str, str] = {}      # finding id -> severity (deduplicated live count)
        self.tools: Dict[str, dict] = {}        # tool -> last tool_status payload
        self.last: dict = {}                    # last event with progress info
        self.history_id: Optional[int] = None
        self.orch = None                        # the running orchestrator: its scan_id is the live history row
        self.started = time.time()
        self.cancel = CancelToken()
        self.secrets: List[str] = []            # credential values to scrub from error text; never serialised
        self._lock = threading.Lock()

    def add(self, ev: ScanEvent) -> None:
        d = ev.to_dict()
        if self.secrets:      # error text, tool details, and findings must never carry a credential
            d["message"] = scrub(d.get("message") or "", self.secrets)
            if isinstance(d.get("data"), dict):
                if ev.type in ("finding", "finding_updated"):
                    d["data"] = scrub_finding_dict(d["data"], self.secrets)
                elif isinstance(d["data"].get("detail"), str):
                    d["data"] = {**d["data"], "detail": scrub(d["data"]["detail"], self.secrets)}
        with self._lock:
            if ev.type in ("finding", "finding_updated") and ev.data:
                self.severity[ev.data.get("id", "")] = ev.data.get("severity", "Info")
            elif ev.type == "tool_status" and ev.data:
                self.tools[ev.data.get("tool", "")] = ev.data
            if ev.type in ("progress", "phase_started", "phase_done"):
                self.last = d
            if len(self.events) >= MAX_EVENTS and ev.type in _DROPPABLE:
                return
            self.events.append(d)

    def since(self, index: int) -> List[dict]:
        with self._lock:
            return self.events[index:]

    def status(self) -> dict:
        with self._lock:
            counts: Dict[str, int] = {}
            for s in self.severity.values():
                counts[s] = counts.get(s, 0) + 1
            last = self.last
            return {"id": self.id, "state": self.state, "error": self.error, "history_id": self.history_id,
                    "overall": 100.0 if self.state == "complete" else last.get("overall", 0.0),
                    "phase": last.get("phase", ""), "message": last.get("message", ""),
                    "eta_seconds": last.get("eta_seconds"), "elapsed": round(time.time() - self.started, 1),
                    "findings": len(self.severity), "counts": counts, "tools": list(self.tools.values())}


class JobManager:
    def __init__(self, history_db=None, output_dir: Optional[Path] = None, lock_name: Optional[str] = None):
        self.history_db = history_db
        self.output_dir = output_dir
        self.lock_name = lock_name
        self.jobs: Dict[str, Job] = {}
        self._lock = threading.Lock()

    def running(self) -> Optional[Job]:
        return next((j for j in list(self.jobs.values()) if j.state == "running"), None)

    def start(self, config) -> Job:
        """config: a ScanConfig that already passed check_scan_allowed."""
        scan_lock = ScanLock(name=self.lock_name)
        with self._lock:
            if self.running():
                raise ScanBusy("A scan is already running.")
            try:
                scan_lock.acquire()
            except ScanLockBusy as e:
                raise ScanBusy(str(e))
            try:
                # built before the job is registered: if this raises, no job is left 'running' to block later scans
                orch = SecurityAgentOrchestrator(config=config, output_dir=self.output_dir, history_db=self.history_db)
                job = Job(uuid.uuid4().hex[:12])
                job.secrets = config.auth.secrets()
                job.orch = orch
                done = [j for j in self.jobs.values() if j.state in FINAL_STATES]
                for old in done[:max(0, len(done) - KEEP_JOBS + 1)]:
                    del self.jobs[old.id]
                self.jobs[job.id] = job
            except BaseException:
                scan_lock.release()
                raise
        ctx = ScanContext(on_event=job.add, cancel=job.cancel)
        try:
            threading.Thread(target=self._run, args=(job, orch, ctx, scan_lock), daemon=True).start()
        except BaseException:
            job.state = "failed"
            job.orch = None
            scan_lock.release()
            raise
        return job

    @staticmethod
    def _run(job: Job, orch, ctx, scan_lock: Optional[ScanLock] = None) -> None:
        """The state is set last: the stream ends as soon as it is final, so the history id and a `failed`
        event must already be in place."""
        final = "failed"
        try:
            try:
                asyncio.run(orch.run_full_scan(ctx))
                final = "cancelled" if getattr(orch, "cancelled", False) else "complete"
            except BaseException as e:      # a crashed scan must end as failed, never stay "running"
                final = "failed"
                job.error = scrub(f"{type(e).__name__}: {e}"[:300], job.secrets)
                job.add(ScanEvent(type="failed", message=job.error))
                sid = getattr(orch, "scan_id", None)
                if sid is not None:         # close the history row too (findings of a crashed scan are not kept)
                    try:
                        ScanHistory(orch.history_db).finish_scan(sid, [], "failed", tools=orch._tool_statuses(ctx))
                    except Exception:
                        pass
            out = getattr(orch, "output_dir", None)
            if out is not None:     # the history database is the record: this JSON copy (evidence too) would outlive a deleted scan
                try:
                    (Path(out) / "scan_results.json").unlink(missing_ok=True)
                except OSError:
                    pass
            job.history_id = getattr(orch, "scan_id", None)
            job.orch = None                 # keep only what the status needs
            job.state = final
        finally:
            if scan_lock is not None:
                scan_lock.release()

    def live_scan_id(self) -> Optional[int]:
        """History row of the scan running now (None when idle or not recorded yet)."""
        job = self.running()
        return getattr(job.orch, "scan_id", None) if job else None

    def get(self, job_id: str) -> Optional[Job]:
        return self.jobs.get(job_id)
