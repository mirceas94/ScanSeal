import sys; sys.path.insert(0, __import__('os').path.join(__import__('os').path.dirname(__file__), '..'))
import asyncio
from scanners.scan_config import ScanConfig
from scanners.auth_gate import check_scan_allowed, AuthorizationError, validate_http_target
def bad(**kw):
    try: check_scan_allowed(ScanConfig(**kw)); return False
    except AuthorizationError as e: return str(e)[:60]
def ok(**kw): return bad(**kw) is False
assert bad() ; assert bad(target_url="ftp://x.com"); assert bad(target_url="http://-oX.com")
assert bad(target_url="http://u:p@x.com"); assert bad(target_url="http://x.com a"); assert bad(target_url="javascript:alert(1)")
assert bad(target_url="http://x.com:99999"); assert bad(source_path="nope_dir"); assert bad(source_path="-rf")
assert bad(target_url="http://example.com")                                  # standard, no consent
assert ok(target_url="http://example.com", profile="quick")                  # passive
assert ok(target_url="http://example.com", authorized=True)
assert ok(target_url="http://127.0.0.1:8766")                                # loopback
assert ok(target_url="http://localhost:8000"); assert ok(target_url="http://[::1]:80")
assert bad(target_url="http://evil.com", authorized=True, scope=["example.com"])
assert ok(target_url="http://a.example.com", authorized=True, scope=["*.example.com"])
assert bad(target_url="http://notexample.com", authorized=True, scope=["*.example.com"]) is not False
assert ok(source_path=".")
# OpenAPI / GraphQL inputs: same host as the target (or in scope), real spec files only, need a target
import os, tempfile
T = "http://127.0.0.1:8766"
assert ok(target_url=T, api_spec=T + "/openapi.json", graphql_url=T + "/graphql")
assert bad(target_url=T, api_spec="http://evil.example/openapi.json")
assert bad(target_url=T, graphql_url="http://evil.example/graphql")
assert bad(target_url=T, api_spec="ftp://127.0.0.1/spec.json") and bad(target_url=T, api_spec="nope.json")
assert bad(api_spec=T + "/openapi.json", source_path=".")              # no web target
assert ok(target_url="http://a.example.com", authorized=True, scope=["*.example.com"], api_spec="http://b.example.com/o.json")
with tempfile.TemporaryDirectory() as d:
    spec, txt = os.path.join(d, "o.yaml"), os.path.join(d, "o.txt")
    open(spec, "w").write("openapi: 3.0.0"); open(txt, "w").write("x")
    cfg = ScanConfig(target_url=T, api_spec=os.path.relpath(spec)) if os.path.splitdrive(spec)[0] == os.path.splitdrive(os.getcwd())[0] else ScanConfig(target_url=T, api_spec=spec)
    check_scan_allowed(cfg); assert os.path.isabs(cfg.api_spec)
    assert bad(target_url=T, api_spec=txt)
# authenticated ZAP scans: one clean header line, login form on the target host with an indicator, valid regexes
from scanners.scan_config import AuthConfig
A = lambda **kw: dict(target_url=T, auth=AuthConfig(**kw))
FORM = dict(login_url=T + "/login", username="admin", password="pw-1234", logged_in_regex="Welcome")
assert ok(**A(header="Authorization: Bearer abc")) and ok(**A(**FORM))
assert bad(**A(header="Authorization Bearer abc")); assert bad(**A(header="X: a\r\nHost: evil"))
assert bad(**A(header="X: a\nY: b")); assert bad(**A(header="Bad Name: v")); assert bad(**A(header="X:   "))
assert bad(**A(**{**FORM, "login_url": "http://evil.example/login"}))
assert bad(**A(**{**FORM, "logged_in_regex": ""})); assert bad(**A(**{**FORM, "password": ""}))
assert bad(**A(**{**FORM, "username_field": "user name"}))
assert bad(**A(**FORM, check_url="http://evil.example/me")); assert bad(**A(**FORM, logged_out_regex="("))
assert bad(auth=AuthConfig(header="X: y"), source_path=".")                  # login needs a web target
r = repr(ScanConfig(target_url=T, auth=AuthConfig(header="Authorization: Bearer tok-SECRET", **FORM)))
assert "tok-SECRET" not in r and "pw-1234" not in r
# orchestrator enforces it
from scanners.orchestrator import SecurityAgentOrchestrator
o=SecurityAgentOrchestrator(config=ScanConfig(target_url="http://example.com"))
try: asyncio.run(o.run_full_scan()); print("FAIL no block")
except AuthorizationError as e: print("orchestrator blocks:", e)
from scanners.auth_gate import is_loopback as _lb
assert _lb("127.1") and _lb("0x7f.1") and _lb("2130706433") and not _lb("8.8.8.8") and not _lb("10.1"), "short loopback forms must match the browser"
print("all ok")
