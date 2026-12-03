"""Scan a Juice Shop on 127.0.0.1:3000 (docker run -d -p 127.0.0.1:3000:3000 bkimminich/juice-shop) and save findings.

    python scripts/e2e/run_juiceshop.py [--profile standard] [--out juiceshop.json]
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_e2e as e  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--profile", default="standard")
ap.add_argument("--out", default="juiceshop.json")
ap.add_argument("--timeout", type=int, default=3600)
a = ap.parse_args()
port = e.free_port()
env = dict(os.environ, SA_API_TOKEN=e.TOKEN)
p = e.start_api(port, env)
try:
    assert e.wait_ready(port), "API did not start"
    code, job = e.call(port, "POST", "/api/scans", {"target_url": "http://127.0.0.1:3000", "profile": a.profile})
    assert code == 202, (code, job)
    end = time.time() + a.timeout
    while time.time() < end:
        _, st = e.call(port, "GET", f"/api/scans/{job['id']}")
        if st["state"] not in ("running", "queued"):
            break
        time.sleep(5)
    if st["state"] == "running":      # timeout: end the scan, keep what it found
        e.stop_scan(port, job["id"])
        _, st = e.call(port, "GET", f"/api/scans/{job['id']}")
    assert st["history_id"] is not None, f"scan {st['state']}: {st.get('error')}"
    _, scan = e.call(port, "GET", f"/api/history/{st['history_id']}")
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(scan, f, indent=1)
    e.call(port, "DELETE", f"/api/history/{st['history_id']}")   # the JSON file is the keepsake
    print(st["state"], len(scan["findings"]), "findings;", {t["tool"]: t["status"] for t in scan["tools"]})
finally:
    e.stop_api(p)
