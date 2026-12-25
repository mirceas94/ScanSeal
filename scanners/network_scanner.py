"""
Network Scanner Module
======================

Performs network-level security scanning including:
- Directory/file enumeration (Gobuster, Dirsearch)
- Subdomain discovery
- Port/service identification (Nmap)
- Web server technology detection (Wappalyzer-like)
"""

import xml.etree.ElementTree as ET
from urllib.parse import urlparse
import os
import subprocess
import logging
import time
from typing import List, Optional

from scanners.data_types import Finding, Severity
from scanners.http_auth import origin_scoped_get
from scanners.redact import scrub
from tools.binpath import which

from scanners.events import arun_cmd, ticking, tool_status


class NetworkScanner:
    """Network-level security scanner."""
    
    def __init__(self, target_url: str = "localhost"):
        self.target_url = target_url
        
        # Parse hostname from URL
        parsed = urlparse(target_url if '://' in target_url else f"//{target_url}")
        self.hostname = parsed.hostname or target_url
        self.port = parsed.port or (443 if parsed.scheme == 'https' else 80)
        
        logging.info(f"Network Scanner initialized for {self.target_url}")
    
    async def scan(self, target: str = "") -> List[Finding]:
        """Orchestrator entry point: security header checks against a web target."""
        if not target.startswith(("http://", "https://")):
            logging.info(f"Network scan skipped, not a web URL: {target}")
            return []
        self.__init__(target)
        findings = await self.check_security_headers(target)
        if getattr(self, 'use_nmap', True):
            findings += await self.run_nmap_scan()
        else:
            tool_status(getattr(self, 'ctx', None), "nmap", "skipped", 0, "off in this profile")
        return findings

    # Services that should rarely be exposed; flagged above plain INFO
    RISKY_SERVICES = {'telnet': Severity.HIGH, 'ftp': Severity.MEDIUM, 'rlogin': Severity.HIGH,
                      'microsoft-ds': Severity.MEDIUM, 'netbios-ssn': Severity.MEDIUM,
                      'ms-wbt-server': Severity.MEDIUM, 'mysql': Severity.MEDIUM,
                      'postgresql': Severity.MEDIUM, 'ms-sql-s': Severity.MEDIUM,
                      'vnc': Severity.MEDIUM, 'redis': Severity.MEDIUM, 'mongodb': Severity.MEDIUM}

    async def _scan_with_nmap(self, target_url: str) -> List[Finding]:
        """Service/version scan of the target host's ports 1-1024 plus the target port; one finding per open port."""
        ctx = getattr(self, 'ctx', None)
        nmap = which('nmap')
        if not nmap:
            logging.warning("Nmap not found. Install: winget install Insecure.Nmap")
            tool_status(ctx, "nmap", "missing", 0, "not installed")
            return []
        host = urlparse(target_url if '://' in target_url else f"//{target_url}").hostname or target_url
        ports = f"1-1024,{self.port}"
        timeout = int(getattr(self, "nmap_timeout", 300) or 300)
        if ctx:
            ctx.log(f"Running Nmap TCP service scan on {host} ports {ports} (timeout {timeout}s)", tool="nmap")
        t0 = time.monotonic()
        try:
            async with ticking(getattr(self, 'ctx', None), 'nmap', timeout):
                result = await self._run_command(
                    [nmap, '-sT', '-Pn', '-sV', '-T4', '-p', ports, '-oX', '-', host], timeout=timeout)
        except subprocess.TimeoutExpired:
            tool_status(ctx, "nmap", "timeout", 0, f"no result within {timeout} s")
            return []
        except Exception as e:  # ScanCancelled is a BaseException and passes through
            tool_status(ctx, "nmap", "failed", 0, str(e))
            return []
        elapsed = time.monotonic() - t0
        if result.returncode != 0:
            logging.error(f"Nmap scan failed: {result.stderr[:300]}")
            tool_status(ctx, "nmap", "failed", 0, (result.stderr or f"exit code {result.returncode}").strip())
            return []
        found = self._parse_nmap_output(result.stdout, host)
        if ctx:
            ctx.log(f"Finished Nmap scan in {elapsed:.1f}s — {len(found)} open port finding(s)", tool="nmap")
        tool_status(ctx, "nmap", "ok", len(found))
        return found

    def _parse_nmap_output(self, output: str, host: str = "") -> List[Finding]:
        """Parse `nmap -oX` XML into findings."""
        findings = []
        try:
            root = ET.fromstring(output)
        except ET.ParseError:
            logging.error("Could not parse nmap XML output")
            return findings
        for port in root.iter('port'):
            if port.find('state').get('state') != 'open':
                continue
            svc = port.find('service')
            name = svc.get('name', 'unknown') if svc is not None else 'unknown'
            version = " ".join(filter(None, [svc.get('product'), svc.get('version')])) if svc is not None else ""
            num = port.get('portid')
            findings.append(Finding(
                id=f"NMAP-{host}-{num}", type=f"Open port {num}/{port.get('protocol')} ({name})",
                severity=self.RISKY_SERVICES.get(name, Severity.INFO),
                owasp_category="A05:2021 - Security Misconfiguration",
                location=f"{host}:{num}",
                description=f"Open {name} service on port {num}" + (f" ({version})" if version else ""),
                tool_source=["nmap"], evidence=version or name,
                remediation="Close or firewall services that do not need to be exposed; keep exposed ones patched.",
                references=["https://nmap.org/book/man.html"], cve_ids=[]))
        return findings

    async def discover_endpoints(self, 
                                 target_url: Optional[str] = None,
                                 wordlist_path: Optional[str] = None) -> List[Finding]:
        """
        Enumerate directories and files on target.
        
        Args:
            target_url: URL to scan (defaults to instance target)
            wordlist_path: Path to custom wordlist file
            
        Returns:
            List of discovered endpoints
        """
        
        url = target_url or self.target_url
        
        logging.info(f"Starting directory enumeration on {url}")
        
        findings = []
        
        # If Nmap tool is available, use it for comprehensive network scanning
        if which('nmap'):
            try:
                logging.info("Using Nmap tool for network scanning")
                findings.extend(await self._scan_with_nmap(url))
                logging.info(f"Nmap scan complete: {len(findings)} findings")
                return findings
            except Exception as e:
                logging.warning(f"Nmap tool failed: {str(e)}")
        
        # Fallback: basic directory enumeration
        logging.info("Falling back to directory enumeration")
        
        try:
            # Use Gobuster for directory brute-forcing
            default_wordlist = str(os.path.join(os.path.dirname(__file__), "default-wordlist.txt"))
            
            cmd = [
                'gobuster',
                'dir',
                '-u', url,
                '-w', wordlist_path or default_wordlist,
                '--threads', '50',
                '-q'  # Quiet mode
            ]
            
            result = await self._run_command(cmd)
            
            # Parse Gobuster output
            for line in result.stdout.split('\n'):
                if len(line.split()) >= 3:  # status code, size, path
                    status_code = int(line.split()[0])
                    path = ' '.join(line.split()[1:])
                    
                    if status_code in [200, 301, 302, 403, 500]:
                        findings.append(Finding(
                            id="",
                            type="Directory/Endpoint Discovery",
                            severity=Severity.INFO,
                            owasp_category="A02:2023 - Security Misconfiguration",
                            location=f"{url}/{path}",
                            description=f"Found accessible endpoint at /{path} (Status: {status_code})",
                            tool_source=["gobuster"],
                            evidence=f"{status_code} - {path}",
                            remediation="Review exposed endpoints and implement proper access controls.",
                            references=[
                                "https://owasp.org/www-project-web-security-testing-guide/v42/Chapter-4-authorization/",
                                "https://github.com/OJ/gobuster"
                            ],
                            cve_ids=[]
                        ))
                        
        except FileNotFoundError:
            logging.warning("Gobuster not found. Install from https://github.com/OJ/gobuster")
        except Exception as e:
            logging.error(f"Directory enumeration failed: {str(e)}")
        
        return findings
    
    async def identify_services(self) -> List[Finding]:
        """Identify running services on target."""
        
        findings = []
        
        # Basic service detection (would use Nmap for full scan)
        
        try:
            # HTTP/S services check
            findings.append(Finding(
                id="",
                type="HTTP Service Detected",
                severity=Severity.INFO,
                owasp_category="A02:2023 - Security Misconfiguration",
                location=f"{self.target_url}",
                description=f"HTTP service detected at port {self.port}",
                tool_source=["custom_service_detector"],
                evidence=f"Port {self.port}: HTTP/HTTPS traffic",
                remediation="Ensure HTTP services use latest security headers and configurations.",
                references=[
                    "https://owasp.org/www-project-secure-headers/",
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"
                ],
                cve_ids=[]
            ))
            
        except Exception as e:
            logging.error(f"Service detection failed: {str(e)}")
        
        return findings
    
    async def check_security_headers(self, target_url: Optional[str] = None) -> List[Finding]:
        """Check for missing security headers."""
        
        url = target_url or self.target_url
        auth = getattr(self, "auth", None)
        secrets = auth.secrets() if auth is not None and hasattr(auth, "secrets") else ()
        ctx = getattr(self, "ctx", None)

        findings = []
        if ctx:
            ctx.log(f"Checking HTTP security headers on {scrub(url, secrets)}", tool="headers")
        t0 = time.monotonic()

        try:
            response = origin_scoped_get(url, auth=auth, timeout=10)
            
            # Common security headers to check
            important_headers = {
                'Strict-Transport-Security': ('HSTS', 'Missing HTTP Strict Transport Security header'),
                'X-Content-Type-Options': ('CTO', 'Missing X-Content-Type-Options header (TXT;nosniff)'),
                'X-Frame-Options': ('XFO', 'Missing X-Frame-Options header (SAMEORIGIN/DENY)'),
                'X-XSS-Protection': ('XSP', 'Missing X-XSS-Protection header'),
                'Content-Security-Policy': ('CSP', 'Missing Content Security Policy header'),
            }
            
            missing_headers = []
            for header, (name, reason) in important_headers.items():
                if header.lower() not in response.headers:
                    missing_headers.append((header, name, reason))

            if missing_headers:
                for header, name, reason in missing_headers:
                    findings.append(Finding(
                        id="",
                        type=f"Missing Security Header - {name}",
                        severity=Severity.MEDIUM,
                        owasp_category="A02:2023 - Security Misconfiguration",
                        location=url,
                        description=f"{reason}",
                        tool_source=["custom_header_checker"],
                        evidence=f"Header '{header}' not present in response headers",
                        remediation=(
                            f"Add {name} header to web server configuration. "
                            f"See OWASP Secure Headers Project for recommended values."
                        ),
                        references=[
                            "https://owasp.org/www-project-secure-headers/",
                            "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"
                        ],
                        cve_ids=[]
                    ))
                    
        except Exception as e:
            msg = scrub(str(e), secrets)
            logging.error(f"Security header check failed: {msg}")
            # e.g. a TLS certificate that does not verify: reported, never a silent "no findings"
            tool_status(getattr(self, 'ctx', None), "headers", "failed", 0, msg)
            return findings
        if ctx:
            ctx.log(
                f"Received HTTP {response.status_code} in {time.monotonic() - t0:.1f}s — {len(findings)} missing security header(s)",
                tool="headers",
            )
        tool_status(ctx, "headers", "ok", len(findings))
        return findings
    
    async def check_exposed_directories(self) -> List[Finding]:
        """Check for commonly exposed sensitive directories."""
        
        findings = []
        
        # Commonly sensitive directories
        sensitive_paths = [
            '/admin',
            '/wp-admin',
            '/phpmyadmin',
            '/.git',
            '/api/debug',
            '/debug',
            '/backup',
            '/.env',
        ]
        
        try:
            import requests
            
            for path in sensitive_paths:
                url = f"{self.target_url}{path}"
                
                try:
                    response = requests.get(url, timeout=5, allow_redirects=True)
                    
                    # Check if directory seems exposed/sensitive
                    indicators = [
                        'login', 'admin', 'dashboard', 'manage'
                    ]
                    
                    if any(indicator in response.url.lower() for indicator in indicators):
                        findings.append(Finding(
                            id="",
                            type="Sensitive Directory Exposure",
                            severity=Severity.HIGH,
                            owasp_category="A01:2023 - Broken Access Control",
                            location=url,
                            description=f"Potentially sensitive directory exposed: {path}",
                            tool_source=["custom_sensitive_path_scanner"],
                            evidence=response.url,
                            remediation=(
                                f"Remove or secure access to {path}. "
                                f"If this is an intentional admin interface, implement strong authentication."
                            ),
                            references=[
                                "https://owasp.org/www-project-top-ten/2023/A01_2023-Broken_Access_Control/"
                            ],
                            cve_ids=[]
                        ))
                        
                except Exception:
                    pass  # Skip if connection fails
                
        except Exception as e:
            logging.error(f"Sensitive directory check failed: {str(e)}")
        
        return findings
    
    async def _run_command(self, cmd: List[str], timeout: int = 300) -> subprocess.CompletedProcess:
        """Run shell command."""
        
        
        try:
            return await arun_cmd(cmd, getattr(self, 'ctx', None), timeout=timeout)
        except Exception:
            raise
    
    async def run_nmap_scan(self) -> List[Finding]:
        """Run nmap against the configured target host."""
        return await self._scan_with_nmap(self.hostname)
