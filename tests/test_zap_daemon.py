"""ZAP daemon lifecycle (6.4 review): random API key, never keyless, port fallback, shutdown at exit."""
import os
import socket
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import tools.zap_tool as z
import tools.registry as reg

started = []


class FakeProc:
    def __init__(self, cmd, **kw):
        self.cmd, self.killed, self.alive = cmd, False, True
        started.append(self)

    def poll(self):
        return None if self.alive else 0

    def wait(self, t=None):
        self.alive = False

    def kill(self):
        self.killed, self.alive = True, False


calls = []
z.subprocess.Popen = FakeProc
reg.find_java = lambda: "java"
z.os.listdir = lambda d: ["zap-2.16.0.jar"]
z.os.path.isdir = lambda d: True
z.os.makedirs = lambda *a, **k: None
z.requests.get = lambda url, params=None, timeout=None: calls.append((url, params))
z.time.sleep = lambda s: None
answering = {"on": False}
z.ZAPClient.is_running = lambda self: answering["on"]

# port 8080 held by another program (a socket we hold here, on the configured port)
busy = socket.socket()
busy.bind(("127.0.0.1", 0))
busy.listen()
z.ZAP_DEFAULT_PORT = busy.getsockname()[1]

c = z.ZAPClient()
real_running = z.ZAPClient.is_running
answering["on"] = False
orig_free = z._free_port
z.ZAPClient.is_running = lambda self: bool(started)   # answers once the daemon was launched
assert c.start_daemon(wait_seconds=5)
cmd = started[0].cmd
assert "api.disablekey=true" not in " ".join(cmd) and "api.disablekey=false" in cmd, "never keyless, even if an old config says so"
for flag in ("start.checkForUpdates=false", "start.checkAddonUpdates=false",
             "start.installAddonUpdates=false", "start.installScannerRules=false", "callhome.enabled=false"):
    assert flag in cmd, f"missing offline/no-auto-update flag: {flag}"
key = next(a.split("=", 1)[1] for a in cmd if a.startswith("api.key="))
assert len(key) >= 24 and c.api_key == key
port = int(cmd[cmd.index("-port") + 1])
assert port != z.ZAP_DEFAULT_PORT, "a busy ZAP_PORT falls back to a free port"
assert c.url == f"http://127.0.0.1:{port}"

c2 = z.ZAPClient()                       # a second scan reuses the same daemon and key
assert c2.start_daemon(wait_seconds=5) and len(started) == 1 and c2.api_key == key

z.shutdown_daemon()
assert calls and calls[0][0].endswith("/JSON/core/action/shutdown/") and calls[0][1]["apikey"] == key
assert not started[0].alive and z._DAEMON == {}
busy.close()

# a daemon that exits at once is reported, not waited on for the whole timeout
started.clear()
z.ZAPClient.is_running = lambda self: False
z.ZAP_DEFAULT_PORT = orig_free()
FakeProc.poll = lambda self: 1
c3 = z.ZAPClient()
assert not c3.start_daemon(wait_seconds=60) and "did not answer" in c3.error

# transient RemoteDisconnected / ConnectionError during ZAP startup or mid-scan retries cleanly
class _OkResp:
    status_code = 200
    def json(self):
        return {"Result": "OK"}

attempts = {"n": 0}
def flaky_get(url, params=None, timeout=None):
    attempts["n"] += 1
    if attempts["n"] <= 4:
        raise z.requests.exceptions.ConnectionError("RemoteDisconnected")
    return _OkResp()

z.requests.get = flaky_get
scanner = z.ZAPDASTScanner("http://127.0.0.1:8000")
scanner.client.url = "http://127.0.0.1:8080"
scanner.client.api_key = "k" * 24
scanner._new_session(wait_seconds=10)
assert attempts["n"] == 5, f"expected retry across _get + _new_session, got {attempts['n']}"
print("all ok")
