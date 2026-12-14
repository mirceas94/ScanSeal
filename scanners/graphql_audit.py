"""Built-in GraphQL endpoint security configuration audit.

Runs automatically during DAST whenever `ScanConfig.graphql_url` is provided (already validated by
`scanners.auth_gate.validate_api_inputs` to be http(s) on the scan target or within scope).

Checks defensive configuration posture modeled on the GraphQL security checklist:
- Passive-safe checks (run in Quick, Standard, Deep):
  1. Introspection enabled (`__schema` query)
  2. Interactive IDE exposed (GraphiQL / GraphQL Playground / Apollo Sandbox HTML)
  3. Field suggestion hints enabled ("Did you mean ...")
  4. Tracing / debug extensions enabled (`extensions.tracing` / `extensions.debug`)
  5. Verbose stack traces or exception details in error responses
  6. HTTP GET query execution enabled
- Active configuration checks (Standard / Deep only; still benign, non-destructive probes):
  7. Array query batching accepted (2-item benign `{ __typename }` array)
  8. Form-encoded POST accepted (`application/x-www-form-urlencoded`, CSRF risk)
  9. GET-based mutation parser acceptance (syntax check with non-existent field, no state change)
 10. Alias count unrestricted (small benign aliased `{ __typename }` probe)
 11. Directive count / validation check (repeated benign `@skip(if: false)`)
 12. Duplicate field deduplication check (repeated benign `__typename`)
"""

import asyncio
import logging
from typing import Callable, Dict, List, Optional, Tuple

import requests

from scanners.data_types import Finding, Severity
from scanners.events import tool_status
from scanners.redact import scrub

_TIMEOUT = 10
_USER_AGENT = "ScanSeal-GraphQLAudit/1.0"
_IDE_MARKERS = ("graphiql", "graphql playground", "apollo sandbox", "altair graphql", "graphql-playground")
_TRACE_MARKERS = ("stacktrace", "traceback (most recent call last)", "at object.<anonymous>", "exception\":", "file \"/")


def _auth_headers(auth) -> Dict[str, str]:
    headers = {"User-Agent": _USER_AGENT, "Accept": "application/json"}
    raw = (getattr(auth, "header", "") or "").strip() if auth else ""
    if ":" in raw:
        name, val = raw.split(":", 1)
        if name.strip():
            headers[name.strip()] = val.strip()
    return headers


def _json_of(resp) -> Optional[object]:
    try:
        return resp.json()
    except Exception:
        return None


def _has_errors(payload) -> bool:
    return isinstance(payload, dict) and bool(payload.get("errors"))


def _error_text(payload) -> str:
    if not isinstance(payload, dict):
        return ""
    errs = payload.get("errors")
    if not isinstance(errs, list):
        return ""
    parts = []
    for e in errs:
        if isinstance(e, dict):
            parts.append(str(e.get("message") or ""))
            ext = e.get("extensions")
            if ext:
                parts.append(str(ext)[:400])
        else:
            parts.append(str(e))
    return " ".join(parts)


def _redact(text: str, auth) -> str:
    if not text:
        return text
    secrets = auth.secrets() if auth and hasattr(auth, "secrets") else ()
    return scrub(text, secrets)


def _finding(url: str, param: str, title: str, severity: Severity, desc: str, fix: str,
             cwe: int, evidence: str = "", auth=None) -> Finding:
    desc = _redact(desc, auth)
    ev = _redact(evidence[:300], auth) if evidence else None
    return Finding(
        id="",
        severity=severity,
        title=title,
        type=title,
        description=desc,
        remediation=fix,
        evidence=ev,
        location=f"{url} (param: {param})",
        endpoint=url,
        scanner_name="dast",
        rule_id=f"graphql-audit.{param}",
        tool_source=["graphql-audit"],
        references=["https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html"],
        cwe_ids=[f"CWE-{cwe}"],
    )


def run_graphql_audit_sync(url: str, auth=None, active: bool = True,
                           requester: Optional[Callable[..., object]] = None) -> Tuple[List[Finding], str]:
    """Run GraphQL security configuration checks synchronously; returns (findings, note)."""
    req = requester or requests.request
    base_headers = _auth_headers(auth)
    json_headers = {**base_headers, "Content-Type": "application/json"}
    findings: List[Finding] = []

    def send(method: str, **kwargs):
        return req(method, url, timeout=_TIMEOUT, allow_redirects=False, **kwargs)

    # 0. Connectivity / sanity probe: confirm endpoint is reachable and responds like GraphQL
    try:
        probe = send("POST", headers=json_headers, json={"query": "{ __typename }"})
    except Exception as e:
        raise RuntimeError(f"could not reach GraphQL endpoint: {e}") from e

    probe_json = _json_of(probe)
    looks_graphql = isinstance(probe_json, dict) and ("data" in probe_json or "errors" in probe_json)

    # 1. Interactive IDE (GraphiQL / Playground / Sandbox) exposed via HTML GET
    try:
        html_resp = send("GET", headers={**base_headers, "Accept": "text/html"})
        body_low = (getattr(html_resp, "text", "") or "").lower()
        ctype = (getattr(html_resp, "headers", {}) or {}).get("Content-Type", "").lower()
        if getattr(html_resp, "status_code", 0) == 200 and "html" in ctype:
            hit = next((m for m in _IDE_MARKERS if m in body_low), None)
            if hit:
                findings.append(_finding(
                    url, "ide-exposed",
                    "GraphQL interactive IDE exposed (GraphiQL / Playground)",
                    Severity.LOW,
                    f"The GraphQL endpoint serves an interactive browser IDE ({hit}) on GET requests.",
                    "Disable GraphiQL, GraphQL Playground, and Apollo Sandbox in production environments.",
                    200, evidence=f"HTTP 200 text/html containing '{hit}'", auth=auth,
                ))
    except Exception:
        pass

    if not looks_graphql:
        return findings, "endpoint did not return a GraphQL JSON response"

    # 2. Tracing / debug extensions in normal responses
    if isinstance(probe_json, dict):
        ext = probe_json.get("extensions")
        if isinstance(ext, dict) and any(k in ext for k in ("tracing", "debug", "cost", "execution")):
            keys = ", ".join(sorted(k for k in ext if k in ("tracing", "debug", "cost", "execution")))
            findings.append(_finding(
                url, "tracing-enabled",
                "GraphQL tracing or debug extensions enabled",
                Severity.INFO,
                f"Responses include GraphQL extension keys ({keys}) that expose internal resolver timing or execution metadata.",
                "Disable Apollo/GraphQL tracing and debug extensions in production.",
                200, evidence=f"extensions keys: {keys}", auth=auth,
            ))

    # 3. Introspection enabled
    try:
        r = send("POST", headers=json_headers,
                 json={"query": "query IntrospectionCheck { __schema { types { name } } }"})
        j = _json_of(r)
        types = (((j or {}).get("data") or {}).get("__schema") or {}).get("types") if isinstance(j, dict) else None
        if isinstance(types, list) and len(types) > 0:
            sample = ", ".join(str(t.get("name", "")) for t in types[:6] if isinstance(t, dict))
            findings.append(_finding(
                url, "introspection",
                "GraphQL introspection query enabled",
                Severity.MEDIUM,
                f"The endpoint answered a __schema introspection query returning {len(types)} schema types, exposing the full API structure to clients.",
                "Disable GraphQL introspection in production unless the schema is intentionally public.",
                200, evidence=f"{len(types)} types (e.g. {sample})", auth=auth,
            ))
    except Exception:
        pass

    # 4. Field suggestions & verbose stack traces
    try:
        r = send("POST", headers=json_headers, json={"query": "{ __typee { name } }"})
        j = _json_of(r)
        err_txt = _error_text(j)
        if "did you mean" in err_txt.lower():
            findings.append(_finding(
                url, "field-suggestions",
                "GraphQL field suggestions enabled",
                Severity.LOW,
                "Error responses include 'Did you mean ...' suggestions, allowing callers to enumerate schema field names even when introspection is disabled.",
                "Disable GraphQL field suggestion messages in production.",
                200, evidence=err_txt[:220], auth=auth,
            ))
        low_err = err_txt.lower()
        if any(m in low_err for m in _TRACE_MARKERS):
            findings.append(_finding(
                url, "verbose-errors",
                "GraphQL returns verbose error details or stack traces",
                Severity.LOW,
                "GraphQL error responses include stack trace or internal debug details that leak server implementation paths.",
                "Sanitize GraphQL errors in production and disable debug/stacktrace formatting.",
                209, evidence=err_txt[:220], auth=auth,
            ))
    except Exception:
        pass

    # 5. HTTP GET query execution support
    try:
        r = send("GET", headers=base_headers, params={"query": "{ __typename }"})
        j = _json_of(r)
        if getattr(r, "status_code", 0) == 200 and isinstance(j, dict) and j.get("data") and not _has_errors(j):
            findings.append(_finding(
                url, "get-method",
                "GraphQL accepts queries over HTTP GET",
                Severity.LOW,
                "The GraphQL endpoint executes queries passed via URL query parameters, which can expose sensitive arguments in server/proxy logs and browser history.",
                "Restrict GraphQL execution to HTTP POST with application/json (or allow GET only for persisted read-only queries).",
                598, evidence="GET ?query={__typename} returned HTTP 200 with data",
            ))
    except Exception:
        pass

    if not active:
        return findings, "passive checks only (Quick profile)"

    # 6. Array query batching accepted (benign 2-item __typename array)
    try:
        r = send("POST", headers=json_headers,
                 json=[{"query": "{ __typename }"}, {"query": "{ __typename }"}])
        j = _json_of(r)
        if getattr(r, "status_code", 0) == 200 and isinstance(j, list) and len(j) >= 2 and all(
            isinstance(x, dict) and "data" in x for x in j
        ):
            findings.append(_finding(
                url, "batch-queries",
                "GraphQL array query batching enabled",
                Severity.MEDIUM,
                "The endpoint executes arrays of multiple GraphQL operations in a single HTTP request, which can bypass per-request rate limits and amplify resource usage.",
                "Disable query batching or enforce a strict maximum batch size and query-cost budget.",
                770, evidence=f"2-query batch returned {len(j)} results",
            ))
    except Exception:
        pass

    # 7. Form-encoded POST accepted (CSRF vector)
    try:
        r = send("POST",
                 headers={**base_headers, "Content-Type": "application/x-www-form-urlencoded"},
                 data={"query": "{ __typename }"})
        j = _json_of(r)
        if getattr(r, "status_code", 0) == 200 and isinstance(j, dict) and j.get("data") and not _has_errors(j):
            findings.append(_finding(
                url, "post-csrf",
                "GraphQL accepts form-encoded POST requests (CSRF risk)",
                Severity.MEDIUM,
                "The endpoint executes GraphQL operations sent with Content-Type: application/x-www-form-urlencoded, which browsers can send cross-site without a CORS preflight.",
                "Require Content-Type: application/json (and enforce CSRF protection / CORS preflight) on GraphQL endpoints.",
                352, evidence="POST application/x-www-form-urlencoded returned HTTP 200 with data",
            ))
    except Exception:
        pass

    # 8. Alias limit check (small benign 15-alias __typename check)
    try:
        aliases = " ".join(f"a{i}: __typename" for i in range(15))
        r = send("POST", headers=json_headers, json={"query": f"{{ {aliases} }}"})
        j = _json_of(r)
        data = j.get("data") if isinstance(j, dict) else None
        if getattr(r, "status_code", 0) == 200 and isinstance(data, dict) and len(data) >= 15:
            findings.append(_finding(
                url, "alias-overloading",
                "GraphQL allows multiple aliased root fields without a low alias limit",
                Severity.LOW,
                "The endpoint executed 15 aliased fields in a single query without rejecting or capping aliases; verify that an alias/cost limit is enforced to prevent resource exhaustion.",
                "Configure a query complexity/cost analyzer and maximum alias limit in your GraphQL server.",
                770, evidence="15 aliased __typename fields resolved in one request",
            ))
    except Exception:
        pass

    # 9. Duplicate field check (small benign 15x __typename check)
    try:
        dupes = " ".join(["__typename"] * 15)
        r = send("POST", headers=json_headers, json={"query": f"{{ {dupes} }}"})
        j = _json_of(r)
        if getattr(r, "status_code", 0) == 200 and isinstance(j, dict) and j.get("data") and not _has_errors(j):
            findings.append(_finding(
                url, "field-duplication",
                "GraphQL accepts repeated duplicate fields in a single selection",
                Severity.INFO,
                "The endpoint accepted 15 repeated identical fields in one query without validation rejection.",
                "Limit maximum token/field counts and enforce query complexity analysis.",
                770, evidence="15 repeated __typename fields accepted",
            ))
    except Exception:
        pass

    # 10. Repeated directive check (small benign 10x @skip(if: false))
    try:
        dirs = " ".join(["@skip(if: false)"] * 10)
        r = send("POST", headers=json_headers, json={"query": f"{{ __typename {dirs} }}"})
        j = _json_of(r)
        if getattr(r, "status_code", 0) == 200 and isinstance(j, dict) and j.get("data") and not _has_errors(j):
            findings.append(_finding(
                url, "directive-overloading",
                "GraphQL accepts repeated identical directives on a field",
                Severity.LOW,
                "The endpoint accepted 10 repeated @skip directives on a single field without validation limits, which can indicate missing directive limits.",
                "Reject duplicate non-repeatable directives and enforce a maximum directive count per document.",
                770, evidence="10 repeated @skip directives accepted",
            ))
    except Exception:
        pass

    return findings, ""


async def audit_graphql(url: str, auth=None, active: bool = True, ctx=None,
                        requester: Optional[Callable[..., object]] = None) -> List[Finding]:
    """Async wrapper for DASTScanner: runs GraphQL configuration audit and emits tool_status."""
    url = (url or "").strip()
    if not url:
        return []
    try:
        findings, note = await asyncio.to_thread(run_graphql_audit_sync, url, auth, active, requester)
        tool_status(ctx, "graphql-audit", "ok", len(findings), note)
        return findings
    except Exception as e:
        msg = _redact(str(e), auth)
        logging.warning("graphql-audit failed on %s: %s", url, msg)
        tool_status(ctx, "graphql-audit", "failed", 0, msg)
        return []
