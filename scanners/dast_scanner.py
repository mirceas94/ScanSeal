"""
DAST Scanner Module
===================

Performs Dynamic Application Security Testing (DAST) including:
- OWASP ZAP automated scanning
- Built-in GraphQL endpoint security audit
- Sensitive data exposure checks on HTTP responses
"""

import asyncio
import logging
import re
from typing import List, Optional

from scanners.data_types import Finding, Severity
from scanners.events import tool_status
from scanners.graphql_audit import audit_graphql
from scanners.http_auth import origin_scoped_get, preflight_auth_check
from scanners.redact import scrub

try:
    from tools.zap_tool import ZAPDASTScanner
    ZAP_TOOL_AVAILABLE = True
except ImportError:
    ZAP_TOOL_AVAILABLE = False
    logging.warning("ZAP tool module not available; ZAP scanning disabled")


def _luhn(num: str) -> bool:
    d = [int(c) for c in num if c.isdigit()][::-1]
    return (sum(d[0::2]) + sum(sum(divmod(2 * x, 10)) for x in d[1::2])) % 10 == 0


_SENSITIVE_PATTERNS = {
    "credit_card": re.compile(r"(?<![\w-])\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}(?![\w-])"),
    # dashes required: bare 9 digits are hashes, ids, timestamps
    "ssn": re.compile(r"(?<![\w-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\w-])"),
    "password": re.compile(r"(?i)(password|passwd|pwd)\s*[=:]\s*['\"]?[^\s'\"]+"),
}


class DASTScanner:
    """Dynamic Application Security Testing scanner."""

    def __init__(self, target_url: str = ""):
        self.target_url = target_url
        logging.info("DAST Scanner initialized for target: %s", target_url)

    async def zap_scan(
        self,
        target_url: Optional[str] = None,
        scan_depth: str = "medium",
        timeout_seconds: int = 600,
        ajax_minutes: int = 0,
    ) -> List[Finding]:
        """Run OWASP ZAP automated security scan."""
        url = target_url or self.target_url
        logging.info("Starting ZAP scan on %s", url)

        if ZAP_TOOL_AVAILABLE:
            try:
                # ZAPDASTScanner never returns mock data; failures become a zap tool_status event
                findings = await ZAPDASTScanner(
                    url,
                    getattr(self, "ctx", None),
                    getattr(self, "api_spec", ""),
                    getattr(self, "graphql_url", ""),
                    getattr(self, "zap_auth", None),
                ).scan(scan_depth, timeout_seconds, ajax_minutes)
                logging.info("ZAP scan via tool complete: %d findings", len(findings))
                return findings
            except Exception as e:
                logging.error("ZAP tool failed: %s", e)
        else:
            logging.warning("ZAP tool module unavailable; no ZAP scan performed")
        return []

    async def scan(self, target: Optional[str] = None) -> List[Finding]:
        """Orchestrator entry point: ZAP + built-in GraphQL audit + sensitive-data check."""
        url = target or self.target_url
        if url:
            self.target_url = url
        if not url.startswith(("http://", "https://")):
            logging.info("DAST skipped, not a web URL: %s", url)
            return []
        ctx = getattr(self, "ctx", None)
        auth = getattr(self, "zap_auth", None)
        secrets = auth.secrets() if auth is not None and hasattr(auth, "secrets") else ()
        if auth is not None and getattr(auth, "header", ""):
            result = await asyncio.to_thread(preflight_auth_check, url, auth, 10)
            if result:
                if result.get("ok"):
                    if ctx:
                        ctx.log(f"Auth preflight OK (HTTP {result.get('status_code')})", tool="dast")
                else:
                    reason = scrub(str(result.get("reason") or ""), secrets)
                    logging.warning("Auth preflight failed: %s", reason)
                    if ctx:
                        ctx.log(
                            f"Auth preflight warning — {reason} Check that the token or session is still valid, "
                            "then update the login header and scan again.",
                            tool="dast",
                        )
                    tool_status(ctx, "auth-preflight", "failed", 0, reason)
        findings: List[Finding] = []
        if getattr(self, "use_zap", True):  # ScanConfig.tools["zap"] = False switches it off
            findings = await self.zap_scan(
                url,
                scan_depth=getattr(self, "zap_depth", "medium"),
                timeout_seconds=getattr(self, "zap_timeout", 600),
                ajax_minutes=getattr(self, "zap_ajax_minutes", 0),
            )
        graphql_url = (getattr(self, "graphql_url", "") or "").strip()
        if graphql_url:
            if ctx:
                ctx.log(f"Running built-in GraphQL security audit on {graphql_url}", tool="graphql")
            gql_found = await audit_graphql(
                graphql_url,
                auth=getattr(self, "zap_auth", None),
                active=getattr(self, "profile", "standard") != "quick",
                ctx=ctx,
            )
            if ctx:
                ctx.log(f"GraphQL audit complete — {len(gql_found)} finding(s)", tool="graphql")
            findings += gql_found
        findings += await self.check_sensitive_data_exposure()
        return findings

    async def check_sensitive_data_exposure(self) -> List[Finding]:
        """Check for sensitive data patterns in the target's HTTP response."""
        findings: List[Finding] = []
        auth = getattr(self, "zap_auth", None)
        secrets = auth.secrets() if auth is not None and hasattr(auth, "secrets") else ()
        ctx = getattr(self, "ctx", None)
        if ctx:
            ctx.log(f"Checking HTTP response for exposed sensitive data patterns on {scrub(self.target_url, secrets)}", tool="dast")
        try:
            response = await asyncio.to_thread(origin_scoped_get, self.target_url, auth, 10)
            for pattern_name, pattern in _SENSITIVE_PATTERNS.items():
                m = pattern.search(response.text)
                if m and (pattern_name != "credit_card" or _luhn(m.group())):
                    findings.append(Finding(
                        id="",
                        type=f"Sensitive Data Exposure - {pattern_name.replace('_', ' ').title()}",
                        severity=Severity.CRITICAL,
                        owasp_category="A03:2023 - Sensitive Data Exposure",
                        location=self.target_url,
                        description=f"Possible {pattern_name} data exposed in response.",
                        tool_source=["custom_sensitive_data_scanner"],
                        evidence=scrub(response.text[:200], secrets),
                        remediation="Implement proper data sanitization and access controls before displaying data.",
                        references=["https://owasp.org/www-project-top-ten/"],
                        cve_ids=[],
                    ))
            if ctx:
                ctx.log(f"Sensitive-data response check complete — {len(findings)} match(es)", tool="dast")
        except Exception as e:
            msg = scrub(str(e), secrets)
            logging.error("Sensitive data check failed: %s", msg)
            if ctx:
                ctx.log(f"Sensitive-data response check skipped: {msg}", tool="dast")
        return findings
