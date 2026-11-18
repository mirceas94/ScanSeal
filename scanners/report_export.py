"""SARIF 2.1.0 export (GitHub code scanning compatible). Finding.evidence is never exported: it may hold secrets."""
import json
from typing import Any, Dict, List

from scanners.data_types import Finding, Severity

def to_sarif(findings: List[Finding], tool_version: str = "1.0") -> Dict[str, Any]:
    """Convert findings to SARIF 2.1.0 format."""
    
    # Build rules - one per unique ruleId
    rules = []
    rule_index_map = {}
    
    for finding in findings:
        # Determine ruleId
        rule_id = finding.rule_id or finding.type or finding.title or "unknown"
        
        if rule_id not in rule_index_map:
            # Add to rules
            tags = []
            if finding.cwe_ids:
                tags.extend(finding.cwe_ids)
            if finding.owasp_category and finding.owasp_category.strip():
                tags.append(finding.owasp_category)
            
            rule = {
                "id": rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "help": {"text": finding.remediation or ""},
                "properties": {}
            }
            
            if tags:
                rule["properties"]["tags"] = tags
            
            rule_index_map[rule_id] = len(rules)
            rules.append(rule)
    
    # Build results
    results = []
    
    for finding in findings:
        # Map severity to SARIF level
        severity_map = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note"
        }
        
        level = severity_map.get(finding.severity, "error")
        
        # Build message
        message_text = finding.title
        if finding.description and finding.description.strip():
            message_text = f"{finding.title}: {finding.description}"
        
        # Build locations
        locations = []
        if finding.file_path:
            # Replace backslashes with forward slashes
            uri = finding.file_path.replace("\\", "/")
            physical_location = {
                "artifactLocation": {"uri": uri}
            }
            if finding.line_number and finding.line_number > 0:
                physical_location["region"] = {"startLine": finding.line_number}
            locations.append({"physicalLocation": physical_location})
        elif finding.endpoint or finding.location:
            locations.append({"physicalLocation": {"artifactLocation": {"uri": finding.endpoint or finding.location}}})
        
        # Build properties
        properties = {
            "severity": finding.severity.value,
            "scanner": finding.scanner_name
        }
        
        # Add security-severity based on severity
        security_severity_map = {
            Severity.CRITICAL: "9.5",
            Severity.HIGH: "8.0",
            Severity.MEDIUM: "5.5",
            Severity.LOW: "3.0",
            Severity.INFO: "0.0"
        }
        
        properties["security-severity"] = security_severity_map.get(finding.severity, "0.0")
        
        if finding.cvss_score is not None:
            properties["cvss"] = finding.cvss_score
        if finding.epss is not None:
            properties["epss"] = finding.epss
            properties["epss-percentile"] = finding.epss_percentile
        if finding.known_exploited:
            properties["known-exploited"] = True
        
        rule_id = finding.rule_id or finding.type or finding.title or "unknown"
        result = {
            "ruleId": rule_id,
            "ruleIndex": rule_index_map[rule_id],
            "level": level,
            "message": {"text": message_text},
            "locations": locations if locations else [],
            "properties": properties
        }
        
        results.append(result)
    
    # Build SARIF structure
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Security Agent",
                        "version": tool_version,
                        "rules": rules
                    }
                },
                "results": results
            }
        ]
    }
    
    return sarif


def write_sarif(findings: List[Finding], path: str) -> None:
    """Write findings to SARIF file."""
    sarif_data = to_sarif(findings)
    
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(sarif_data, f, indent=2, ensure_ascii=False)
