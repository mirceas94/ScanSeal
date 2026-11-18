"""
Shared Data Types
=================

Common data structures and enums used across all scanner modules.
This avoids circular imports between orchestrator, sast_scanner, dast_scanner, etc.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Optional, List


class Severity(Enum):
    """Security vulnerability severity levels."""
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


@dataclass
class Finding:
    """A security finding/vulnerability from any scanner."""
    id: str
    severity: Severity
    title: str = ""
    description: str = ""
    remediation: Optional[str] = None
    evidence: Optional[str] = None
    
    # Location information
    location: Optional[str] = None
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    endpoint: Optional[str] = None
    method: Optional[str] = None
    
    # Source tracking
    scanner_name: str = "Unknown"
    rule_id: Optional[str] = None
    
    # Type and categorization (backward compatibility)
    type: Optional[str] = None
    owasp_category: Optional[str] = None
    
    # Additional metadata (backward compatibility)
    tool_source: Optional[List[str]] = None
    references: Optional[List[str]] = None
    cve_ids: Optional[List[str]] = None
    
    # Timestamps
    timestamp: str = ""

    # Normalized classification (see scanners/normalize.py)
    cwe_ids: Optional[List[str]] = None      # e.g. ["CWE-79"]
    cvss_score: Optional[float] = None

    # Exploitation data added when a stored scan is read (backend/enrich.py); never stored, so to_dict leaves it out
    epss: Optional[float] = None             # 0-1 chance of exploitation in the next 30 days
    epss_percentile: Optional[float] = None
    known_exploited: bool = False            # listed in the CISA KEV catalog
    kev_added: Optional[str] = None

    def __post_init__(self):
        # scanners pass type=; the report/GUI read title
        self.title = self.title or self.type or ""

    def to_dict(self) -> dict:
        """Convert finding to dictionary for JSON serialization."""
        return {
            "id": self.id,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "location": self.location,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "endpoint": self.endpoint,
            "method": self.method,
            "scanner_name": self.scanner_name,
            "rule_id": self.rule_id,
            "type": self.type,
            "owasp_category": self.owasp_category,
            "tool_source": self.tool_source,
            "references": self.references,
            "cve_ids": self.cve_ids,
            "timestamp": self.timestamp,
            "cwe_ids": self.cwe_ids,
            "cvss_score": self.cvss_score
        }


@dataclass 
class ScanResult:
    """Container for complete scan results."""
    tool: str
    findings: list
    
    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "findings": [f.to_dict() for f in self.findings]
        }
