"""
Semgrep Integration Module
===========================

Integrates Semgrep for SAST (Static Application Security Testing).
Detects code vulnerabilities, secrets, and security issues.

Installation:
    pip install semgrep

Usage:
    semgrep --config auto .  # Auto-detect rules
    semgrep config open      # Show all available rules
"""

import os
import asyncio
import logging
from pathlib import Path
from typing import List, Optional
from dataclasses import dataclass
import subprocess

from scanners.orchestrator import Finding, Severity


@dataclass
class SemgrepFinding:
    """Semgrep vulnerability finding."""
    rule_id: str
    path: str
    start_line: int
    message: str
    severity: str
    extra: dict = None
    
    def to_finding(self, tool_source: str) -> Finding:
        return Finding(
            id=f"SEMGREP-{self.rule_id}",
            type=self._categorize_vulnerability(),
            severity=Severity[self.severity.upper()] if self.severity in Severity.__members__ else Severity.MEDIUM,
            owasp_category=self._get_owasp_category(self.rule_id),
            location=f"{self.path}:{self.start_line}",
            description=self.message,
            tool_source=[tool_source],
            evidence=f"Rule: {self.rule_id}\nSeverity: {self.severity}\nLine {self.start_line}: {self.message[:200]}",
            remediation=self._get_remediation(self.rule_id),
            references=["https://semgrep.dev/docs/writing-rules/"] + [
                f"https://semgrep.dev/rule#{self.rule_id.replace('/', '_')}" if self.rule_id else "https://semgrep.dev/rule"
            ],
            cve_ids=[]
        )
    
    def _categorize_vulnerability(self) -> str:
        """Categorize finding based on rule ID."""
        vuln_types = {
            'sqli': 'SQL Injection Risk',
            'xss': 'Cross-Site Scripting (XSS)',
            'csrf': 'Cross-Site Request Forgery',
            'secret': 'Secret/Credential Leak',
            'auth': 'Authentication Weakness',
            'idori': 'Insecure Direct Object Reference',
            'pathtraversal': 'Path Traversal Vulnerability',
            'command_injection': 'Command Injection Risk',
        }
        
        for key, type_name in vuln_types.items():
            if key in self.rule_id.lower():
                return type_name
        
        return "Security Vulnerability"
    
    def _get_owasp_category(self, rule_id: str) -> str:
        """Map Semgrep rule to OWASP category."""
        mappings = {
            'sqli': 'A03:2023 - Injection',
            'xss': 'A03:2023 - Injection',
            'csrf': 'A02:2023 - Cryptographic Failures',
            'secret': 'A07:2023 - Authentication Bypass',
            'auth': 'A07:2023 - Authentication Bypass',
            'idori': 'A01:2023 - Broken Access Control',
            'pathtraversal': 'A01:2023 - Broken Access Control',
        }
        return mappings.get('sqli', 'A05:2023 - Security Misconfiguration')
    
    def _get_remediation(self, rule_id: str) -> str:
        """Get remediation guidance."""
        remediations = {
            'sqli': "Use parameterized queries or ORM methods. Never concatenate user input into SQL.",
            'xss': "Implement output encoding and use Content-Security-Policy headers.",
            'csrf': "Add CSRF tokens to all state-changing forms.",
            'secret': "Use environment variables or secure vaults for secrets.",
            'auth': "Implement proper authentication with strong password policies.",
            'idori': "Verify user authorization before accessing resources.",
        }
        for key, remediation in remediations.items():
            if key in rule_id.lower():
                return remediation
        return "Review and fix the security vulnerability."


class SemgrepScanner:
    """Semgrep SAST Scanner integration."""
    
    def __init__(self, target_path: Optional[str] = None):
        """Initialize scanner.
        
        Args:
            target_path: Path to scan (defaults to current directory)
        """
        self.target_path = target_path or "."
        self.findings: List[Finding] = []
        self.semgrep_installed = False
        
        logging.info(f"Semgrep Scanner initialized for path: {self.target_path}")
    
    def is_installed(self) -> bool:
        """Check if Semgrep is installed."""
        try:
            result = subprocess.run(
                ["semgrep", "--version"],
                capture_output=True,
                timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
            )
            self.semgrep_installed = result.returncode == 0
            return self.semgrep_installed
        except FileNotFoundError:
            self.semgrep_installed = False
            return False
    
    async def scan_codebase(self) -> List[Finding]:
        """Scan codebase for vulnerabilities.
        
        Returns:
            List of findings discovered by Semgrep.
        """
        if not Path(self.target_path).exists():
            logging.error(f"Path does not exist: {self.target_path}")
            return self.findings
        
        logging.info(f"Starting Semgrep scan on: {self.target_path}")
        
        # Use Semgrep with auto-detect rules (security focus)
        cmd = [
            "semgrep",
            "--config", "auto",
            "--severity", "warning",
            f"--quiet",  # Suppress verbose output, still show results
            self.target_path
        ]
        
        try:
            result = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
            )
            
            stdout, stderr = await result.communicate()
            
            if result.returncode == 0:
                self._parse_results(stdout.decode('utf-8'))
                logging.info(f"Semgrep scan complete. Found {len(self.findings)} findings.")
            else:
                logging.warning(f"Semgrep returned errors: {stderr.decode('utf-8')[:500]}")
            
        except FileNotFoundError:
            logging.error("Semgrep not found. Please install it: pip install semgrep")
            return self.findings
        except Exception as e:
            logging.error(f"Error during Semgrep scan: {str(e)}")
        
        return self.findings
    
    def _parse_results(self, output: str):
        """Parse Semgrep JSON output."""
        import json
        
        try:
            # Semgrep outputs JSON by default with --json flag or in stdout
            if "Rule" in output or "path" in output.lower():
                data = json.loads(output)
                
                for result in data.get("results", []):
                    match = result.get("match") or {}
                    
                    finding = SemgrepFinding(
                        rule_id=result.get("rule_id", "unknown"),
                        path=match.get("file_path", ""),
                        start_line=match.get("start", {}).get("line", 0),
                        message=match.get("message", ""),
                        severity=result.get("severity", "MEDIUM"),
                        extra=result
                    )
                    
                    self.findings.append(finding.to_finding("Semgrep"))
                    
        except json.JSONDecodeError:
            logging.error("Failed to parse Semgrep output as JSON")
    
    def get_security_rules(self) -> str:
        """Get available security rules from Semgrep."""
        try:
            result = subprocess.run(
                ["semgrep", "config", "list"],
                capture_output=True,
                text=True,
                timeout=30,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
            )
            return result.stdout if result.returncode == 0 else "Failed to list rules"
        except Exception as e:
            return f"Error listing rules: {str(e)}"


class SemgrepSecretScanner:
    """Specialized secret detection using Semgrep."""
    
    def __init__(self, target_path: str = "."):
        self.target_path = target_path
    
    async def scan_for_secrets(self) -> List[Finding]:
        """Scan for hardcoded secrets and credentials."""
        rules = [
            # AWS/Azure/GCP credentials
            "https://github.com/semgrep/rules/tree/master/packages/aws",
            "https://github.com/semgrep/rules/tree/master/packages/azure",
            "https://github.com/semgrep/rules/tree/master/packages/gcp",
        ]
        
        # Combined rules for secrets
        cmd = [
            "semgrep",
            "--config", "auto,aws,azure,gcp,docker",  # Include cloud provider detection
            f"--quiet",
            self.target_path
        ]
        
        findings = []
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
            )
            stdout, stderr = await process.communicate()
            
            if process.returncode == 0:
                # Parse secret findings
                import json
                data = json.loads(stdout.decode('utf-8'))
                
                for result in data.get("results", []):
                    match = result.get("match") or {}
                    finding = SemgrepFinding(
                        rule_id=result.get("rule_id", "secret-leak"),
                        path=match.get("file_path", ""),
                        start_line=match.get("start", {}).get("line", 0),
                        message=match.get("message", "Potential secret detected"),
                        severity="CRITICAL",
                        extra=result
                    )
                    findings.append(finding.to_finding("Semgrep Secrets"))
            
        except Exception as e:
            logging.error(f"Secret scan error: {str(e)}")
        
        return findings
