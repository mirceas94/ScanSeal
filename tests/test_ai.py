"""AI settings (plan 7.2a): config save, key never returned / logged / written to ai.json, key bound to its host,
no redirect follow, clear errors for a bad key and an offline provider. No earlier test file covers backend/ai.py."""
import json
import logging
import os
import socket
import sys
import tempfile
import threading
import io
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient

from backend import ai
from backend.server import create_app

TOKEN = "t" * 24
AUTH = {"Authorization": f"Bearer {TOKEN}"}
KEY = "sk-or-v1-TESTKEY-0123456789abcdef"
LOG = io.StringIO()       # every log record of the run: the key must never appear
_h = logging.StreamHandler(LOG)
logging.getLogger().addHandler(_h)
logging.getLogger().setLevel(logging.DEBUG)


class FakeStore(dict):
    def get(self, host):
        return super().get(host)

    def set(self, host, key):
        self[host] = key

    def delete(self, host):
        self.pop(host, None)


def serve(handler_cls):
    srv = HTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


seen = {"provider": [], "elsewhere": []}


class Elsewhere(BaseHTTPRequestHandler):
    def do_POST(self):
        seen["elsewhere"].append(self.headers.get("Authorization"))
        self.send_response(200)
        self.end_headers()

    do_GET = do_POST        # a followed 302 turns the POST into a GET: count any request that arrives

    def log_message(self, *a):
        pass


other, OTHER_URL = serve(Elsewhere)


class Provider(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        seen["provider"].append((self.headers.get("Authorization"), body))
        model = body["model"]
        if model == "redir":
            self.send_response(302)
            self.send_header("Location", OTHER_URL + "/steal")
            self.end_headers()
            return
        code = {"ok": 200, "bad": 401}.get(model, 500)
        out = json.dumps({"error": {"message": f"Invalid key {self.headers.get('Authorization')}"}} if code != 200 else {"choices": []}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


prov, PROV_URL = serve(Provider)


def env():
    d = Path(tempfile.mkdtemp())
    store = FakeStore()
    settings = ai.AISettings(d / "ai.json", store=store)
    c = TestClient(create_app(TOKEN, history_db=str(d / "h.db"), ai_settings=settings), base_url="http://127.0.0.1:8731")
    seen["provider"].clear()
    seen["elsewhere"].clear()
    return c, store, d / "ai.json"


def put(c, **body):
    return c.put("/api/ai/config", headers=AUTH, json=body)


def test_save_openrouter_key_never_returned_or_in_file():
    c, store, path = env()
    r = put(c, provider="openrouter", base_url="https://evil.example/v1", model="openai/gpt-4o-mini", api_key=KEY)
    assert r.status_code == 200
    j = r.json()
    assert j["base_url"] == "https://openrouter.ai/api/v1"     # a client-sent address is ignored for the preset
    assert j["key_set"] is True and KEY not in r.text
    assert store["openrouter.ai"] == KEY
    assert KEY not in path.read_text() and KEY not in c.get("/api/ai/config", headers=AUTH).text
    assert KEY not in LOG.getvalue()


def test_key_kept_when_omitted_and_cleared_on_request():
    c, store, _ = env()
    put(c, provider="openrouter", model="m", api_key=KEY)
    assert put(c, provider="openrouter", model="m2").json()["key_set"] is True
    assert put(c, provider="openrouter", model="m2", api_key="").json()["key_set"] is True
    assert put(c, provider="openrouter", model="m2", clear_key=True).json()["key_set"] is False


def test_key_bound_to_host_switching_never_sends_old_key():
    c, store, _ = env()
    put(c, provider="openrouter", model="m", api_key=KEY)
    r = put(c, provider="custom", base_url=PROV_URL + "/v1", model="ok")
    assert r.json()["key_set"] is False
    t = c.post("/api/ai/test", headers=AUTH)
    assert t.status_code == 400 and "API key" in t.json()["detail"]
    assert seen["provider"] == []       # nothing sent, with or without a header


BAD_URLS = ["ftp://x.example", "http://example.com/v1", "https://u:p@x.example/v1",
                                 "https://x.example/v1?k=1", "https://x.example/v1#f", "not a url", ""]


def test_bad_base_url_refused():
    for url in BAD_URLS:
        c, store, _ = env()
        r = put(c, provider="custom", base_url=url, model="m", api_key=KEY)
        assert r.status_code == 400 and KEY not in r.text and not store, url


def test_unknown_fields_and_bad_model_refused():
    c, _, _ = env()
    assert put(c, provider="openrouter", model="m", extra=1).status_code == 422
    assert put(c, provider="openrouter", model="bad model; rm").status_code == 400
    assert put(c, provider="local", model="m").status_code == 422


def test_connection_ok_sends_no_finding_data():
    c, _, _ = env()
    put(c, provider="custom", base_url=PROV_URL + "/v1", model="ok", api_key=KEY)
    r = c.post("/api/ai/test", headers=AUTH)
    assert r.status_code == 200 and r.json()["ok"] is True and KEY not in r.text
    auth, body = seen["provider"][0]
    assert auth == f"Bearer {KEY}" and body["max_tokens"] == 1
    assert body["messages"] == [{"role": "user", "content": "Reply with OK."}]


def test_bad_key_error_is_clear_and_scrubbed():
    c, _, _ = env()
    put(c, provider="custom", base_url=PROV_URL + "/v1", model="bad", api_key=KEY)
    r = c.post("/api/ai/test", headers=AUTH)
    assert r.status_code == 400 and "refused the key" in r.json()["detail"]
    assert KEY not in r.text and KEY not in LOG.getvalue()      # the provider echoed the key; it is scrubbed


def test_redirect_not_followed_header_never_leaves():
    c, _, _ = env()
    put(c, provider="custom", base_url=PROV_URL + "/v1", model="redir", api_key=KEY)
    r = c.post("/api/ai/test", headers=AUTH)
    assert r.status_code == 400 and "redirect" in r.json()["detail"]
    assert seen["elsewhere"] == []


def test_offline_provider():
    c, _, _ = env()
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()       # nothing listens there now
    put(c, provider="custom", base_url=f"http://127.0.0.1:{port}/v1", model="ok", api_key=KEY)
    r = c.post("/api/ai/test", headers=AUTH)
    assert r.status_code == 400 and "Could not reach" in r.json()["detail"] and KEY not in r.text


def test_routes_need_token():
    c, _, _ = env()
    assert c.get("/api/ai/config").status_code == 401
    assert c.post("/api/ai/test").status_code == 401


def test_wincred_round_trip():
    if os.name != "nt":
        return      # Windows Credential Manager only
    store = ai.WinCredStore()
    host = f"test-{uuid.uuid4().hex}.invalid"
    try:
        assert store.get(host) is None
        store.set(host, KEY)
        assert store.get(host) == KEY
    finally:
        store.delete(host)
    assert store.get(host) is None


def test_wincred_delete_all_removes_only_ours():
    """The uninstaller's --remove-ai-keys (plan 10.14): every SecurityAgent/ai/* key goes, other credentials stay."""
    if os.name != "nt":
        return
    store = ai.WinCredStore()
    hosts = [f"test-{uuid.uuid4().hex}.invalid" for _ in range(2)]
    foreign = f"test-{uuid.uuid4().hex}.invalid"
    other = ai.WinCredStore()
    other.PREFIX = "SecurityAgentTest/other/"      # same machinery, a name outside our prefix
    try:
        for h in hosts:
            store.set(h, KEY)
        other.set(foreign, KEY)
        assert store.delete_all() >= 2
        assert all(store.get(h) is None for h in hosts)
        assert other.get(foreign) == KEY
        assert store.delete_all() == 0
    finally:
        other.delete(foreign)
        for h in hosts:
            store.delete(h)


def test_remove_ai_keys_flag():
    from backend import desktop
    called = []
    real = ai.WinCredStore.delete_all
    ai.WinCredStore.delete_all = lambda self: called.append(1) or 0
    try:
        if os.name == "nt":
            assert desktop.main(["--remove-ai-keys"]) == 0 and called == [1]
    finally:
        ai.WinCredStore.delete_all = real


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    assert KEY not in LOG.getvalue()
    print("ok")
