"""End-to-end check: real backend + real scanners against a local deliberately vulnerable app.

    python scripts/e2e/run_e2e.py [--profile quick] [--no-dast] [--keep]

Starts vuln_app on a free loopback port and the API (python -m backend) on another (history goes to your real ~/.security-agent; the scan is deleted unless --keep), runs one scan over HTTP,
polls it to the end, then asserts on the stored result. A check whose tool is not installed (tool status
not "ok") is reported SKIP, not FAIL. Needs the same tools as a normal scan; exit code 1 on any FAIL.
"""
import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, ROOT)
from backend.desktop import free_port, wait_ready  # noqa: E402
APP_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vuln_app")
TOKEN = "e2e-" + "x" * 24


def start_api(port: int, env: dict) -> subprocess.Popen:
    # own process group on Windows, so stop_api can send Ctrl+Break (a graceful stop that runs the exit hooks)
    flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    return subprocess.Popen([sys.executable, "-m", "backend", "--port", str(port)], cwd=ROOT, env=env, creationflags=flags)


def stop_api(p: subprocess.Popen) -> None:
    """Stop the API so its exit hook runs: that hook shuts down the ZAP daemon it started."""
    if p.poll() is not None:
        return
    p.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
    try:
        p.wait(40)
    except subprocess.TimeoutExpired:
        p.kill()


def stop_scan(port: int, job_id: str, wait: float = 60) -> None:
    """Cancel a scan that is still running and wait for it to end, so no tool process or 'running' row is left."""
    call(port, "POST", f"/api/scans/{job_id}/cancel")
    end = time.time() + wait
    while time.time() < end and call(port, "GET", f"/api/scans/{job_id}")[1].get("state") == "running":
        time.sleep(1)


def call(port: int, method: str, path: str, body=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw and r.headers.get_content_type() == "application/json" else raw)
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", default="quick")
    ap.add_argument("--no-dast", action="store_true", help="skip the web phase (no ZAP/Java needed)")
    ap.add_argument("--timeout", type=int, default=1200, help="seconds to wait for the scan")
    ap.add_argument("--keep", action="store_true", help="keep the scan in history afterwards")
    a = ap.parse_args()

    app_port, api_port = free_port(), free_port()
    env = dict(os.environ, SA_API_TOKEN=TOKEN)         # real HOME: feroxbuster fails without one; the scan is deleted at the end
    procs = [subprocess.Popen([sys.executable, os.path.join(APP_DIR, "app.py"), str(app_port)]),
             start_api(api_port, env)]
    results = []
    job_id = None

    def check(name, ok, detail="", skip=False):
        results.append(("SKIP" if skip else "PASS" if ok else "FAIL", name, detail))

    try:
        if not (wait_ready(app_port) and wait_ready(api_port)):
            check("servers started", False)
            return report(results)
        body = {"target_url": f"http://127.0.0.1:{app_port}", "source_path": APP_DIR, "profile": a.profile}
        if a.no_dast:
            body["phases"] = {"dast": False, "network": False}
        code, job = call(api_port, "POST", "/api/scans", body)
        job_id = job.get("id") if code == 202 else None
        check("scan accepted", code == 202, f"HTTP {code} {job if code != 202 else ''}")
        if code != 202:
            return report(results)
        end, st = time.time() + a.timeout, {}
        while time.time() < end:
            _, st = call(api_port, "GET", f"/api/scans/{job['id']}")
            if st["state"] not in ("running", "queued"):
                break
            time.sleep(2)
        check("scan finished complete", st.get("state") == "complete", f"state={st.get('state')} error={st.get('error')}")
        if st.get("history_id") is None:
            return report(results)
        _, scan = call(api_port, "GET", f"/api/history/{st['history_id']}")
        findings = scan["findings"]
        tools = {t["tool"]: t["status"] for t in scan["tools"]}
        text = lambda f: json.dumps(f).lower()                                   # noqa: E731
        check("findings stored", len(findings) > 0, f"{len(findings)} findings, tools={tools}")
        check("no tool failed", "failed" not in tools.values(), str([t for t in scan["tools"] if t["status"] == "failed"]))

        def need(label, tool_names, pred):
            ran = [t for t in tool_names if tools.get(t) == "ok"]
            if not ran:
                return check(label, False, f"none of {tool_names} ran ok", skip=True)
            check(label, any(pred(f) for f in findings), f"via {ran}")

        need("SAST: command/eval/sql in app.py", ["semgrep", "bandit"],
             lambda f: "app.py" in text(f) and any(k in text(f) for k in ("shell", "eval", "sql", "inject")))
        need("secret: hardcoded key in app.py", ["gitleaks", "trufflehog", "semgrep"],
             lambda f: "app.py" in text(f) and any(k in text(f) for k in ("secret", "aws", "credential", "key")))
        need("dependency: old flask/requests/pyyaml", ["pip-audit", "trivy", "grype"],
             lambda f: any(p in text(f) for p in ("flask", "requests", "pyyaml")))
        if not a.no_dast:
            need("DAST: missing security headers or XSS/SQLi", ["zap", "nuclei", "httpx", "sqlmap", "dalfox"],
                 lambda f: any(k in text(f) for k in ("header", "x-frame", "content security", "xss", "cross site", "sql")))
        for fmt in ("html", "json"):
            code, _ = call(api_port, "GET", f"/api/history/{st['history_id']}/report.{fmt}")
            check(f"report.{fmt} served", code == 200, f"HTTP {code}")
        if not a.keep:
            code, _ = call(api_port, "DELETE", f"/api/history/{st['history_id']}")
            check("scan deleted", code == 204, f"HTTP {code}")
        return report(results)
    finally:
        if job_id:     # timeout, crash or Ctrl+C: end the scan before the API goes away
            try:
                stop_scan(api_port, job_id)
            except Exception:
                pass
        stop_api(procs[1])
        procs[0].terminate()
        for p in procs:
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()


def report(results) -> int:
    for status, name, detail in results:
        print(f"{status:4}  {name}" + (f"  ({detail})" if detail and status != "PASS" else ""))
    return 1 if any(r[0] == "FAIL" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
