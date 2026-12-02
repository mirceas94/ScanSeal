"""Tests for the built-in GraphQL endpoint security configuration audit."""
import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Severity
from scanners.graphql_audit import audit_graphql, run_graphql_audit_sync
from scanners.scan_config import AuthConfig


class FakeResp:
    def __init__(self, status_code=200, json_data=None, text="", headers=None):
        self.status_code = status_code
        self._json = json_data
        self.text = text
        self.headers = headers or {"Content-Type": "application/json"}

    def json(self):
        if self._json is None:
            raise ValueError("not json")
        return self._json


def _vulnerable_requester(method, url, **kwargs):
    headers = kwargs.get("headers") or {}
    if method == "GET" and "text/html" in headers.get("Accept", ""):
        return FakeResp(200, text="<html><title>GraphiQL</title></html>", headers={"Content-Type": "text/html"})
    if method == "GET" and (kwargs.get("params") or {}).get("query"):
        return FakeResp(200, json_data={"data": {"__typename": "Query"}})
    if method == "POST" and headers.get("Content-Type") == "application/x-www-form-urlencoded":
        return FakeResp(200, json_data={"data": {"__typename": "Query"}})
    body = kwargs.get("json")
    if isinstance(body, list):
        return FakeResp(200, json_data=[{"data": {"__typename": "Query"}}, {"data": {"__typename": "Query"}}])
    q = (body or {}).get("query", "")
    if "__schema" in q:
        return FakeResp(200, json_data={"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}]}}})
    if "__typee" in q:
        return FakeResp(200, json_data={"errors": [{
            "message": "Cannot query field '__typee'. Did you mean '__type'?",
            "extensions": {"stacktrace": ["Traceback (most recent call last): supersecret-tok"]},
        }]})
    if "a0: __typename" in q:
        return FakeResp(200, json_data={"data": {f"a{i}": "Query" for i in range(15)}})
    return FakeResp(200, json_data={"data": {"__typename": "Query"}, "extensions": {"tracing": {"version": 1}}})


def test_full_active_audit_and_secret_redaction():
    seen_headers = []

    def tracking_req(method, url, **kwargs):
        seen_headers.append(kwargs.get("headers") or {})
        return _vulnerable_requester(method, url, **kwargs)

    auth = AuthConfig(header="Authorization: Bearer supersecret-tok")
    findings, note = run_graphql_audit_sync("https://example.com/graphql", auth=auth, active=True, requester=tracking_req)
    assert note == ""
    assert any(h.get("Authorization") == "Bearer supersecret-tok" for h in seen_headers)
    by_rule = {f.rule_id: f for f in findings}
    expected = {
        "graphql-audit.ide-exposed",
        "graphql-audit.tracing-enabled",
        "graphql-audit.introspection",
        "graphql-audit.field-suggestions",
        "graphql-audit.verbose-errors",
        "graphql-audit.get-method",
        "graphql-audit.batch-queries",
        "graphql-audit.post-csrf",
        "graphql-audit.alias-overloading",
        "graphql-audit.field-duplication",
        "graphql-audit.directive-overloading",
    }
    assert expected <= set(by_rule), set(by_rule)
    assert by_rule["graphql-audit.introspection"].severity == Severity.MEDIUM
    assert by_rule["graphql-audit.batch-queries"].severity == Severity.MEDIUM
    assert by_rule["graphql-audit.post-csrf"].severity == Severity.MEDIUM
    # Auth secret must never appear in finding text/evidence
    for f in findings:
        assert "supersecret-tok" not in (f.evidence or "")
        assert "supersecret-tok" not in (f.description or "")


def test_quick_profile_passive_only():
    findings, note = run_graphql_audit_sync("https://example.com/graphql", active=False, requester=_vulnerable_requester)
    assert "Quick" in note
    rules = {f.rule_id for f in findings}
    assert "graphql-audit.introspection" in rules
    assert "graphql-audit.batch-queries" not in rules
    assert "graphql-audit.post-csrf" not in rules


def test_hardened_endpoint_clean():
    def hardened(method, url, **kwargs):
        if method == "GET":
            return FakeResp(405, text="Method Not Allowed", headers={"Content-Type": "text/plain"})
        headers = kwargs.get("headers") or {}
        if headers.get("Content-Type") != "application/json":
            return FakeResp(415, json_data={"errors": [{"message": "Unsupported Media Type"}]})
        body = kwargs.get("json")
        if isinstance(body, list):
            return FakeResp(400, json_data={"errors": [{"message": "Batching disabled"}]})
        q = (body or {}).get("query", "")
        if "__schema" in q or "__typee" in q or "a0:" in q or "@skip" in q or q.count("__typename") > 1:
            return FakeResp(400, json_data={"errors": [{"message": "Query rejected"}]})
        return FakeResp(200, json_data={"data": {"__typename": "Query"}})

    findings, _ = run_graphql_audit_sync("https://example.com/graphql", active=True, requester=hardened)
    assert findings == []


def test_async_wrapper_emits_tool_status():
    events = []

    class Ctx:
        def emit(self, kind, **kw):
            events.append((kind, kw))

    findings = asyncio.run(audit_graphql("https://example.com/graphql", active=False, ctx=Ctx(), requester=_vulnerable_requester))
    assert findings and events[-1][0] == "tool_status"
    assert events[-1][1]["data"]["tool"] == "graphql-audit" and events[-1][1]["data"]["status"] == "ok"


if __name__ == "__main__":
    test_full_active_audit_and_secret_redaction()
    test_quick_profile_passive_only()
    test_hardened_endpoint_clean()
    test_async_wrapper_emits_tool_status()
    print("graphql audit: ok")
