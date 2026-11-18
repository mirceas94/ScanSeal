"""Plan 10.6: closing the app leaves no process behind. Manual, Windows only: needs a desktop, the built exe and the real tools.

    python scripts/e2e/run_leak_check.py [--exe dist/SecurityAgent/SecurityAgent.exe] [--only sast,network,dast] [--wait 240]

For each scan kind (source code with Semgrep, network with Nmap, web with ZAP) and each way of ending the app (the window's close
button, and a hard kill from Task Manager: taskkill /F without /T) it: starts the built exe, starts a scan, waits until the tool's
process exists, records every descendant of the app (and ZAP's Java, whose parent chain breaks), ends the app, and checks that none
of the recorded processes (same PID and start time) is still alive. Exit code 1 on any FAIL.

The app runs with USERPROFILE and HOME in a scratch folder, so a killed scan cannot leave a half-written scan in your real history.
Only the processes it recorded are ever killed, never by name: your own java or python keeps running.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, ROOT)
from backend.desktop import free_port, wait_ready  # noqa: E402

APP_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vuln_app")
TOKEN = "leak-" + "x" * 24
# scan kind -> (request body for the other phases off, regex that the tool's process matches in "name commandline")
KINDS = {
    "sast": ({"network": False, "dast": False, "dependency": False}, re.compile(r"semgrep", re.I)),
    "network": ({"sast": False, "dast": False, "dependency": False}, re.compile(r"nmap\.exe", re.I)),
    "dast": ({"sast": False, "network": False, "dependency": False}, re.compile(r"java\.exe.*\.security-agent.zap", re.I)),
}


# Started by Windows itself (the Parental Controls service, WpcMonSvc, when a program like nmap starts) with the app as its
# parent: it belongs to the OS, not to us, and no job can end it. Seen once, in the network run (2026-11-14).
OS_HELPERS = {"wpcmon.exe"}


def ps(script: str):
    """Run a PowerShell snippet that prints JSON; return it parsed ([] when empty)."""
    r = subprocess.run(["powershell", "-NoProfile", "-Command", script], capture_output=True, text=True, timeout=60)
    out = r.stdout.strip()
    data = json.loads(out) if out else []
    return data if isinstance(data, list) else [data]


def processes():
    rows = ps("Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine,"
              "@{n='Started';e={$_.CreationDate.ToString('o')}} | ConvertTo-Json -Compress")
    return {r["ProcessId"]: r for r in rows}


def tree(app_pid: int, since: str, procs: dict) -> dict:
    """Descendants of the app, plus ZAP's java (started by a cmd that has already gone): {pid: (started, name)}."""
    kids, todo = {}, [app_pid]
    while todo:
        pid = todo.pop()
        for p in procs.values():
            if p["ParentProcessId"] == pid and p["ProcessId"] not in kids and p["ProcessId"] != app_pid:
                kids[p["ProcessId"]] = p
                todo.append(p["ProcessId"])
    for p in procs.values():
        if p["Started"] >= since and re.search(r"java\.exe.*\.security-agent.zap", f"{p['Name']} {p.get('CommandLine') or ''}", re.I):
            kids[p["ProcessId"]] = p
    return {pid: (p["Started"], p["Name"]) for pid, p in kids.items() if p["Name"].lower() not in OS_HELPERS}


def alive(tracked: dict) -> list:
    now = processes()
    return [(pid, name) for pid, (started, name) in tracked.items() if pid in now and now[pid]["Started"] == started]


def listen_port(pid: int, timeout: float = 40) -> int:
    end = time.time() + timeout
    while time.time() < end:
        out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True).stdout
        for line in out.splitlines():
            f = line.split()
            if len(f) >= 5 and f[3] == "LISTENING" and f[4] == str(pid) and f[1].startswith("127.0.0.1:"):
                return int(f[1].rsplit(":", 1)[1])
        time.sleep(0.5)
    return 0


def call(port: int, method: str, path: str, body=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def run_one(exe: str, kind: str, mode: str, wait: float, scratch: str, vuln_port: int) -> tuple:
    off, want = KINDS[kind]
    env = dict(os.environ, SA_API_TOKEN=TOKEN, USERPROFILE=scratch, HOME=scratch)
    since = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - 2))   # processes before this are not ours
    app = subprocess.Popen([exe], env=env, cwd=os.path.dirname(exe))
    tracked: dict = {}
    try:
        port = listen_port(app.pid)
        if not port:
            return "FAIL", "the app never listened on a port (does a second SecurityAgent.exe own it?)"
        code, job = call(port, "POST", "/api/scans", {"target_url": f"http://127.0.0.1:{vuln_port}", "source_path": APP_DIR,
                                                       "profile": "standard", "phases": off})
        if code != 202:
            return "FAIL", f"scan not accepted: HTTP {code} {job}"
        end = time.time() + wait
        while time.time() < end:
            procs = processes()
            if any(want.search(f"{procs[k]['Name']} {procs[k].get('CommandLine') or ''}") for k in tree(app.pid, since, procs)):
                break
            if app.poll() is not None:
                return "FAIL", "the app exited by itself"
            time.sleep(1.5)
        else:
            return "SKIP", f"the {kind} tool never started within {wait:.0f} s (not installed, or the scan ended first)"
        tracked = tree(app.pid, since, processes())
        t0 = time.time()
        if mode == "graceful":
            subprocess.run(["powershell", "-NoProfile", "-Command", f"(Get-Process -Id {app.pid}).CloseMainWindow() | Out-Null"], timeout=30)
            try:
                app.wait(45)
            except subprocess.TimeoutExpired:
                return "FAIL", "the app did not exit within 45 s of the close button"
        else:
            subprocess.run(["taskkill", "/F", "/PID", str(app.pid)], capture_output=True)   # no /T: the job must do the rest
            app.wait(15)
        exit_s = time.time() - t0
        time.sleep(5)    # Windows ends job members right away; the pause is only for slow process teardown
        left = alive(tracked)
        if left:
            return "FAIL", f"{len(left)} of {len(tracked)} still running after {exit_s:.0f} s: {left}"
        return "PASS", f"{len(tracked)} child processes, all gone; app exited in {exit_s:.0f} s"
    finally:
        if app.poll() is None:
            app.kill()
        for pid, name in alive(tracked):    # only what we recorded; reported above as a FAIL
            subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", default=os.path.join(ROOT, "dist", "SecurityAgent", "SecurityAgent.exe"))
    ap.add_argument("--only", default=",".join(KINDS))
    ap.add_argument("--wait", type=float, default=240, help="seconds to wait for the tool's process to appear")
    a = ap.parse_args()
    if os.name != "nt" or not os.path.isfile(a.exe):
        print(f"Windows only, and the built exe must exist: {a.exe}")
        return 2
    vuln_port = free_port()
    vuln = subprocess.Popen([sys.executable, os.path.join(APP_DIR, "app.py"), str(vuln_port)])
    results = []
    try:
        if not wait_ready(vuln_port):
            print("vuln_app did not start")
            return 2
        for kind in a.only.split(","):
            for mode in ("graceful", "hard"):
                with tempfile.TemporaryDirectory(prefix="sa-leak-", ignore_cleanup_errors=True) as scratch:
                    r = run_one(a.exe, kind, mode, a.wait, scratch, vuln_port)
                results.append((kind, mode) + r)
                print(f"{r[0]:4}  {kind:8} {mode:9} {r[1]}", flush=True)
    finally:
        vuln.kill()
    print()
    bad = [r for r in results if r[2] == "FAIL"]
    print(f"{len(results) - len(bad)} of {len(results)} runs without a leak" + (f", {len(bad)} FAILED" if bad else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
