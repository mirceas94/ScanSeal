"""Built-UI serving (backend/ui_files.py) and the desktop bridge (backend/desktop.py): one-time launch nonce, no token
in static files, API still guarded, path traversal refused, Save dialog bridge."""
import base64
import hashlib
import os
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient

from backend.desktop import Bridge
from backend.server import create_app

TOKEN, NONCE = "t" * 24, "n" * 16
tmp = Path(tempfile.mkdtemp())
dist = tmp / "dist"
(dist / "assets").mkdir(parents=True)
(dist / "index.html").write_text("<!doctype html><html><head><script>var theme=1</script><script type='module' src='/assets/a.js'></script><title>x</title></head><body>app</body></html>", encoding="utf-8")
(dist / "assets" / "a.js").write_text("console.log(1)", encoding="utf-8")
(tmp / "secret.txt").write_text("outside", encoding="utf-8")

c = TestClient(create_app(TOKEN, history_db=tmp / "h.db", ui_dir=dist, launch_nonce=NONCE), base_url="http://127.0.0.1")

# plain page: public, no token in it
r = c.get("/")
assert r.status_code == 200 and "app" in r.text and TOKEN not in r.text and "__SA_TOKEN__" not in r.text
assert "no-store" in r.headers["cache-control"]
# a wrong nonce gets nothing, and does not spend the real one
assert TOKEN not in c.get("/?launch=wrong").text
# the right nonce injects the token once; the CSP allows exactly that script by hash
r = c.get(f"/?launch={NONCE}")
script = re.search(r"<script>(.*?)</script>", r.text).group(1)
assert TOKEN in script and "sessionStorage" in script
digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
assert f"'sha256-{digest}'" in r.headers["content-security-policy"]
assert TOKEN not in c.get(f"/?launch={NONCE}").text                    # spent
plain = c.get("/").headers["content-security-policy"]
inline = "'sha256-" + base64.b64encode(hashlib.sha256(b"var theme=1").digest()).decode() + "'"
assert inline in plain and f"'sha256-{digest}'" not in plain           # the page's own inline script is allowed, the token one only when sent
assert inline in r.headers["content-security-policy"]

# static files and client-side routes
assert c.get("/assets/a.js").text == "console.log(1)"
assert "app" in c.get("/history").text                                 # an unknown path falls back to the app

# traversal and the API
assert "outside" not in c.get("/..%2fsecret.txt").text
assert "outside" not in c.get("/assets/..%2f..%2fsecret.txt").text
assert c.get("/api/profiles").status_code == 401                       # still needs the token
assert c.get("/api/profiles", headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 200
assert c.get("/api/nope", headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 404   # not the app page
assert c.post("/", json={}).status_code == 401                         # only GET is public
assert c.get("/", headers={"Host": "evil.example"}).status_code == 403  # host guard still applies to the UI

# without ui_dir nothing changes: no page, API guarded
c2 = TestClient(create_app(TOKEN, history_db=tmp / "h2.db"), base_url="http://127.0.0.1")
assert c2.get("/").status_code == 401
# a missing build is an error at startup, not a blank window
try:
    create_app(TOKEN, ui_dir=tmp / "nope")
    raise AssertionError("expected FileNotFoundError")
except FileNotFoundError:
    pass


# ---- Save dialog bridge ----------------------------------------------------------------------------------
class FakeWindow:
    def __init__(self, result):
        self.result, self.calls = result, []

    def create_file_dialog(self, kind, **kw):
        self.calls.append((kind, kw))
        return self.result


b = Bridge()
out = tmp / "saved.json"
b._window = FakeWindow(str(out))
assert b.save_file("..\\evil/report.json", base64.b64encode(b'{"a":1}').decode()) is True
assert out.read_bytes() == b'{"a":1}'
assert b._window.calls[0][1]["save_filename"] == "report.json"          # only the base name is offered
b._window = FakeWindow(None)
assert b.save_file("r.json", base64.b64encode(b"x").decode()) is False  # cancelled: nothing written
try:
    b.save_file("r.json", "not base64!!")
    raise AssertionError("expected ValueError")
except ValueError:
    pass
assert not hasattr(Bridge, "window") and "_window" in vars(b)           # the window object is private: not exposed to the page
# closing the window cancels a running scan
class FakeCancel:
    def __init__(self): self.set = False
    def cancel(self): self.set = True


class FakeJob:
    def __init__(self): self.cancel = FakeCancel()


class FakeJobs:
    def __init__(self): self.job = FakeJob()
    def running(self): return None if self.job.cancel.set else self.job


from backend.desktop import stop_scan
fj = FakeJobs()
stop_scan(fj, wait=2)
assert fj.job.cancel.set                                                # cancelled, and the wait ended once it stopped
class Idle:
    def running(self): return None
stop_scan(Idle())                                                       # nothing running: returns at once
# without the WebView2 runtime pywebview would fall back to Internet Explorer and the UI would be blank: say so instead
import backend.desktop as desktop
from unittest import mock
with mock.patch.object(desktop, "webview2_present", return_value=False), mock.patch("ctypes.windll", create=True) as win:
    assert desktop.main(["--dist", str(dist)]) == 3
    assert "WebView2" in win.user32.MessageBoxW.call_args[0][1]         # shown in a dialog (a windowed build has no console)
assert isinstance(desktop.webview2_present(), bool)
print("ui serving: ok")
