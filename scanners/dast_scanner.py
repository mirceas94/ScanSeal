"""
DAST Scanner Module
===================

Performs Dynamic Application Security Testing (DAST) including:
- OWASP ZAP automated scanning
- SQL injection testing with SQLMap
- XSS detection with XSStrike
- Authentication/authorization testing
"""

import logging
import subprocess
import asyncio
from typing import List, Optional
from dataclasses import dataclass

from scanners.data_types import Finding, Severity
from scanners.events import arun_cmd
from scanners.graphql_audit import audit_graphql

# Try to import tool modules for better integration
try:
    from tools.zap_tool import ZAPDASTScanner
    ZAP_TOOL_AVAILABLE = True
except ImportError:
    ZAP_TOOL_AVAILABLE = False
    print("Warning: ZAP tool module not available, using basic implementation")


@dataclass
class DASTResult:
    """Result from a single DAST test."""
    severity: Severity
    vulnerability_type: str
    location: str
    description: str
    request_id: str
    
    def to_finding(self, tool_source: str) -> Finding:
        return Finding(
            id="",  # Set by orchestrator
            type=self.vulnerability_type.replace("_", " ").title(),
            severity=self.severity,
            owasp_category="A05:2023 - Security Misconfiguration",
            location=self.location,
            description=self.description,
            tool_source=[tool_source],
            evidence=f"Found via {tool_source}",
            remediation=f"Review and fix the {self.vulnerability_type} at {self.location}",
            references=["https://owasp.org/"],
            cve_ids=[]
        )


def _luhn(num: str) -> bool:
    d = [int(c) for c in num if c.isdigit()][::-1]
    return (sum(d[0::2]) + sum(sum(divmod(2 * x, 10)) for x in d[1::2])) % 10 == 0


class DASTScanner:
    """Dynamic Application Security Testing scanner."""
    
    def __init__(self, target_url: str = ""):
        self.target_url = target_url
        self.scan_results: List[DASTResult] = []
        
        logging.info(f"DAST Scanner initialized for target: {target_url}")
    
    async def zap_scan(
        self,
        target_url: Optional[str] = None,
        scan_depth: str = "medium",
        timeout_seconds: int = 600,
        ajax_minutes: int = 0
    ) -> List[Finding]:
        """
        Run OWASP ZAP automated security scan.
        
        Args:
            target_url: URL to scan (defaults to instance target)
            scan_depth: 'shallow', 'medium', or 'deep'
            timeout_seconds: Maximum scan duration
            
        Returns:
            List of vulnerability findings
        """
        
        url = target_url or self.target_url
        
        logging.info(f"Starting ZAP scan on {url}")
        
        if ZAP_TOOL_AVAILABLE:
            try:
                # ZAPDASTScanner never returns mock data; failures become a zap tool_status event
                findings = await ZAPDASTScanner(url, getattr(self, 'ctx', None), getattr(self, 'api_spec', ''), getattr(self, 'graphql_url', ''),
                                                 getattr(self, 'zap_auth', None)).scan(scan_depth, timeout_seconds, ajax_minutes)
                logging.info(f"ZAP scan via tool complete: {len(findings)} findings")
                return findings
            except Exception as e:
                logging.error(f"ZAP tool failed: {str(e)}")
        else:
            logging.warning("ZAP tool module unavailable; no ZAP scan performed")
        return []

    async def scan(self, target: Optional[str] = None) -> List[Finding]:
        """Orchestrator entry point: ZAP + lightweight custom checks."""
        url = target or self.target_url
        if url:
            self.target_url = url
        if not url.startswith(("http://", "https://")):
            logging.info(f"DAST skipped, not a web URL: {url}")
            return []
        findings = []
        if getattr(self, 'use_zap', True):  # ScanConfig.tools["zap"] = False switches it off
            findings = await self.zap_scan(url, scan_depth=getattr(self, 'zap_depth', 'medium'),
                                           timeout_seconds=getattr(self, 'zap_timeout', 600),
                                           ajax_minutes=getattr(self, 'zap_ajax_minutes', 0))
        graphql_url = (getattr(self, 'graphql_url', '') or '').strip()
        if graphql_url:
            findings += await audit_graphql(
                graphql_url,
                auth=getattr(self, 'zap_auth', None),
                active=getattr(self, 'profile', 'standard') != 'quick',
                ctx=getattr(self, 'ctx', None),
            )
        findings += await self.xss_scan(url)
        findings += await self.check_sensitive_data_exposure()
        return findings
    
    async def sqlmap_test(self, target_url: Optional[str] = None) -> List[Finding]:
        """
        Test database injection vulnerabilities with SQLMap.
        
        Args:
            target_url: URL to test (defaults to instance target)
            
        Returns:
            List of SQL injection findings
        """
        
        url = target_url or self.target_url
        
        logging.info(f"Starting SQLMap injection test on {url}")
        
        findings = []
        
        try:
            # Check if SQLMap is available
            if not await self._check_sqlmap():
                logging.warning("SQLMap not found. Install from https://github.com/sqlmapproject/sqlmap")
                return findings
            
            # SQLMap command for basic injection test
            cmd = [
                "sqlmap",
                "-u", url,
                "--batch",  # Non-interactive mode
                "--dbs"     # List databases
            ]
            
            result = await self._run_command(cmd)
            
            if result.returncode == 0 and 'Database' in result.stdout:
                logging.info(f"SQLMap found database access from {url}")
                findings.append(Finding(
                    id="",
                    type="Database Access",
                    severity=Severity.HIGH,
                    owasp_category="A05:2023 - Injection",
                    location=url,
                    description="SQL injection vulnerability detected. Database enumeration possible via SQLMap.",
                    tool_source=["sqlmap"],
                    evidence=result.stdout[:500],
                    remediation="Use parameterized queries and avoid dynamic SQL construction",
                    references=["https://owasp.org/www-community/attacks/SQL_Injection"],
                    cve_ids=[]
                ))
            elif result.returncode != 0:
                logging.warning(f"SQLMap returned error: {result.stderr[:200]}")
                
        except Exception as e:
            logging.error(f"SQLMap test failed: {str(e)}")
        
        return findings
    
    async def xss_scan(self, target_url: Optional[str] = None) -> List[Finding]:
        """
        Scan for XSS vulnerabilities.
        
        Args:
            target_url: URL to scan
            
        Returns:
            List of XSS findings
        """
        
        url = target_url or self.target_url
        
        logging.info(f"Starting XSS scan on {url}")
        
        findings = []
        
        # XSS test payloads
        xss_payloads = [
            "<script>alert('XSS')</script>",
            "javascript:alert(1)",
            "<img src=x onerror=alert(1)>",
            "'><script>alert(1)</script>",
            "onmouseover=alert(1)"
        ]
        
        # Check for common vulnerable patterns (server-side check)
        try:
            import requests
            
            response = requests.get(url, timeout=10)
            
            # Check if inputs are reflected without encoding (basic heuristic)
            for payload in xss_payloads[:3]:  # Test first few payloads
                if payload in response.text:
                    findings.append(Finding(
                        id="",
                        type="Cross-Site Scripting (XSS)",
                        severity=Severity.CRITICAL,
                        owasp_category="A05:2023 - Injection",
                        location=f"{url}",
                        description=f"Reflected XSS vulnerability detected. Payload '{payload[:50]}...' was reflected in response.",
                        tool_source=["custom_xss_scanner"],
                        evidence=payload,
                        remediation="Implement proper output encoding and Content Security Policy (CSP)",
                        references=[
                            "https://owasp.org/www-community/attacks/xss/",
                            "https://portswigger.net/web-security/cross-site-scripting"
                        ],
                        cve_ids=[]
                    ))
                    
        except Exception as e:
            logging.error(f"XSS scan failed: {str(e)}")
        
        return findings
    
    async def auth_test(self) -> List[Finding]:
        """Test authentication and authorization weaknesses."""
        
        findings = []
        
        # Check for common auth issues
        
        # 1. Login page detection
        try:
            import requests
            
            response = requests.get(self.target_url, timeout=10)
            
            login_indicators = [
                "login", "sign in", "signin", "authenticate", "session"
            ]
            
            if any(indicator.lower() in response.text.lower() for indicator in login_indicators):
                findings.append(Finding(
                    id="",
                    type="Authentication Interface Detected",
                    severity=Severity.INFO,
                    owasp_category="A06:2023 - Broken Authentication",
                    location=self.target_url,
                    description="Login interface detected. Further testing recommended.",
                    tool_source=["custom_auth_scanner"],
                    evidence=response.url,
                    remediation="",  # No issue here, just detection
                    references=[],
                    cve_ids=[]
                ))
                
        except Exception as e:
            logging.error(f"Auth test failed: {str(e)}")
        
        return findings
    
    async def check_broken_access_control(self) -> List[Finding]:
        """Check for broken access control (IDOR)."""
        
        findings = []
        
        # This would require interactive testing typically
        # Placeholder for automated IDOR detection
        
        logging.info("Access control testing requires manual review or custom automation")
        
        return findings
    
    async def check_sensitive_data_exposure(self) -> List[Finding]:
        """Check for sensitive data in responses."""
        
        findings = []
        
        try:
            import requests
            
            response = requests.get(self.target_url, timeout=10)
            
            # Check for sensitive data patterns
            sensitive_patterns = {
                "credit_card": r"(?<![\w-])\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}(?![\w-])",
                "ssn": r"(?<![\w-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\w-])",  # dashes required: bare 9 digits are hashes, ids, timestamps
                "password": r"(?i)(password|passwd|pwd)\s*[=:]\s*['\"]?[^\s'\"]+",
            }
            
            for pattern_name, pattern in sensitive_patterns.items():
                import re
                m = re.search(pattern, response.text)
                if m and (pattern_name != "credit_card" or _luhn(m.group())):
                    findings.append(Finding(
                        id="",
                        type=f"Sensitive Data Exposure - {pattern_name.replace('_', ' ').title()}",
                        severity=Severity.CRITICAL,
                        owasp_category="A03:2023 - Sensitive Data Exposure",
                        location=self.target_url,
                        description=f"Possible {pattern_name} data exposed in response.",
                        tool_source=["custom_sensitive_data_scanner"],
                        evidence=response.text[:200],
                        remediation="Implement proper data sanitization and access controls before displaying data.",
                        references=["https://owasp.org/www-project-top-ten/"],
                        cve_ids=[]
                    ))
                    
        except Exception as e:
            logging.error(f"Sensitive data check failed: {str(e)}")
        
        return findings
    
    async def _zap_reconnaissance(self, url: str):
        """Perform reconnaissance to discover endpoints."""
        
        # This would integrate with ZAP API for actual scanning
        pass
    
    async def _zap_active_scan(self, url: str, config: dict):
        """Run active scan (fuzzing, injection tests)."""
        pass
    
    async def _zap_passive_scan(self, url: str):
        """Run passive scan (monitor traffic for vulnerabilities)."""
        pass
    
    async def _run_command(self, cmd: List[str]) -> subprocess.CompletedProcess:
        """Run shell command."""
        
        return await arun_cmd(cmd, getattr(self, 'ctx', None), timeout=600)
    
    async def _check_sqlmap(self) -> bool:
        """Check if SQLMap is installed."""
        try:
            result = await asyncio.create_subprocess_exec(
                "sqlmap", "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
            )
            _, _ = await result.communicate()
            return True
        except FileNotFoundError:
            return False
        except Exception:
            return False