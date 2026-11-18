"""Run the local API: python -m backend [--port 8731]. Listens on 127.0.0.1 only. `python -m backend scan ...` runs a scan (backend/cli.py)."""
import argparse
import os
import secrets
import sys

if sys.argv[1:2] == ["scan"]:       # CI mode (plan 9.3): python -m backend scan ...
    from backend.cli import main
    sys.exit(main(sys.argv[2:]))

import uvicorn

from backend.server import create_app

p = argparse.ArgumentParser()
p.add_argument("--port", type=int, default=8731)
p.add_argument("--origin", action="append", default=[], help="extra allowed browser origin (e.g. a dev server)")
a = p.parse_args()

from scanners.repo import sweep
sweep()     # clones of repository scans that a crash or a kill left behind
token = os.environ.get("SA_API_TOKEN") or secrets.token_urlsafe(24)
print(f"Security Agent API on http://127.0.0.1:{a.port}")
if "SA_API_TOKEN" not in os.environ:
    print(f"API token (this run only): {token}")
uvicorn.run(create_app(token, allowed_origins=a.origin), host="127.0.0.1", port=a.port, log_level="warning")
