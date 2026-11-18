import sys
import os
import json
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Finding, Severity
from scanners.report_export import to_sarif, write_sarif

def test_level_mapping():
    """Test severity level mapping to SARIF level."""
    test_cases = [
        (Severity.CRITICAL, "error"),
        (Severity.HIGH, "error"),
        (Severity.MEDIUM, "warning"),
        (Severity.LOW, "note"),
        (Severity.INFO, "note")
    ]
    
    for severity, expected_level in test_cases:
        finding = Finding(
            id="test-1",
            severity=severity,
            title="Test Finding",
            description="Test",
            scanner_name="test"
        )
        
        sarif = to_sarif([finding])
        result = sarif["runs"][0]["results"][0]
        assert result["level"] == expected_level, f"Severity {severity} should map to {expected_level}, got {result['level']}"

def test_windows_path_normalization():
    """Test that Windows paths are converted to forward slashes."""
    finding = Finding(
        id="test-2",
        severity=Severity.HIGH,
        title="Test Finding",
        description="Test",
        scanner_name="test",
        file_path="src\\app.py",
        line_number=10
    )
    
    sarif = to_sarif([finding])
    result = sarif["runs"][0]["results"][0]
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "src/app.py"
    assert location["region"]["startLine"] == 10

def test_no_region_when_line_number_none():
    """Test that region is omitted when line_number is None."""
    finding = Finding(
        id="test-3",
        severity=Severity.MEDIUM,
        title="Test Finding",
        description="Test",
        scanner_name="test",
        file_path="src\\app.py",
        line_number=None
    )
    
    sarif = to_sarif([finding])
    result = sarif["runs"][0]["results"][0]
    location = result["locations"][0]["physicalLocation"]
    assert "artifactLocation" in location
    assert "region" not in location

def test_endpoint_only_finding():
    """Test endpoint-only finding (no file path)."""
    finding = Finding(
        id="test-4",
        severity=Severity.LOW,
        title="Endpoint Finding",
        description="Test",
        scanner_name="test",
        endpoint="http://example.com/api/users"
    )
    
    sarif = to_sarif([finding])
    result = sarif["runs"][0]["results"][0]
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "http://example.com/api/users"
    assert "region" not in location

def test_empty_location():
    """Test finding with no location information."""
    finding = Finding(
        id="test-5",
        severity=Severity.INFO,
        title="Test Finding",
        description="Test",
        scanner_name="test"
    )
    
    sarif = to_sarif([finding])
    result = sarif["runs"][0]["results"][0]
    assert result["locations"] == []

def test_rule_deduplication():
    """Test that findings with same rule_id share one rule."""
    finding1 = Finding(
        id="test-6a",
        severity=Severity.HIGH,
        title="Test Finding",
        description="Test",
        scanner_name="test",
        rule_id="test-rule",
        file_path="src\\app.py",
        line_number=10
    )
    
    finding2 = Finding(
        id="test-6b",
        severity=Severity.MEDIUM,
        title="Test Finding",
        description="Test",
        scanner_name="test",
        rule_id="test-rule",
        file_path="src\\app.py",
        line_number=20
    )
    
    sarif = to_sarif([finding1, finding2])
    run = sarif["runs"][0]
    
    # Should have only one rule
    assert len(run["tool"]["driver"]["rules"]) == 1
    
    # Both results should have same ruleIndex (0)
    for result in run["results"]:
        assert result["ruleIndex"] == 0

def test_evidence_not_in_output():
    """Test that evidence is not included in SARIF output."""
    finding = Finding(
        id="test-7",
        severity=Severity.CRITICAL,
        title="Test Finding",
        description="Test",
        remediation="Fix this issue",
        evidence="secret-password-123",
        scanner_name="test"
    )
    
    sarif = to_sarif([finding])
    
    # Serialize to JSON and check evidence is not present
    json_str = json.dumps(sarif, ensure_ascii=False)
    assert "secret-password-123" not in json_str

def test_write_sarif():
    """Test that write_sarif function works correctly."""
    finding = Finding(
        id="test-8",
        severity=Severity.HIGH,
        title="Write Test Finding",
        description="Test write function",
        scanner_name="test"
    )
    
    with tempfile.NamedTemporaryFile(mode='w', suffix='.sarif', delete=False) as f:
        temp_path = f.name
    
    try:
        write_sarif([finding], temp_path)
        
        # Read back the file
        with open(temp_path, 'r', encoding='utf-8') as f:
            loaded_sarif = json.load(f)
        
        # Check version
        assert loaded_sarif["version"] == "2.1.0"
        
        # Check structure
        run = loaded_sarif["runs"][0]
        assert run["tool"]["driver"]["name"] == "Security Agent"
        assert len(run["results"]) == 1
        
    finally:
        os.unlink(temp_path)

def test_description_empty():
    """Test finding with empty description."""
    finding = Finding(
        id="test-9",
        severity=Severity.MEDIUM,
        title="Title Only",
        description="",
        scanner_name="test"
    )
    
    sarif = to_sarif([finding])
    result = sarif["runs"][0]["results"][0]
    assert result["message"]["text"] == "Title Only"

def test_security_severity_properties():
    """Test that security-severity properties are correctly set."""
    test_cases = [
        (Severity.CRITICAL, "9.5"),
        (Severity.HIGH, "8.0"),
        (Severity.MEDIUM, "5.5"),
        (Severity.LOW, "3.0"),
        (Severity.INFO, "0.0")
    ]
    
    for severity, expected_severity in test_cases:
        finding = Finding(
            id="test-10",
            severity=severity,
            title="Test Finding",
            description="Test",
            scanner_name="test"
        )
        
        sarif = to_sarif([finding])
        result = sarif["runs"][0]["results"][0]
        assert result["properties"]["security-severity"] == expected_severity

def test_cvss_score_property():
    """Test that cvss score is included in properties when present."""
    finding = Finding(
        id="test-11",
        severity=Severity.HIGH,
        title="Test Finding",
        description="Test",
        scanner_name="test",
        cvss_score=8.5
    )
    
    sarif = to_sarif([finding])
    result = sarif["runs"][0]["results"][0]
    assert result["properties"]["cvss"] == 8.5

def test_cvss_score_absent_when_none():
    """Test that cvss property is not present when cvss_score is None."""
    finding = Finding(
        id="test-12",
        severity=Severity.MEDIUM,
        title="Test Finding",
        description="Test",
        scanner_name="test",
        cvss_score=None
    )
    
    sarif = to_sarif([finding])
    result = sarif["runs"][0]["results"][0]
    assert "cvss" not in result["properties"]


def test_location_fallback_and_wrapper():
    f = Finding(id="t", severity=Severity.LOW, title="T", location="http://x/y")
    loc = to_sarif([f])["runs"][0]["results"][0]["locations"][0]
    assert loc["physicalLocation"]["artifactLocation"]["uri"] == "http://x/y"


if __name__ == "__main__":
    test_level_mapping()
    test_windows_path_normalization()
    test_no_region_when_line_number_none()
    test_endpoint_only_finding()
    test_empty_location()
    test_rule_deduplication()
    test_evidence_not_in_output()
    test_write_sarif()
    test_description_empty()
    test_security_severity_properties()
    test_cvss_score_property()
    test_cvss_score_absent_when_none()
    test_location_fallback_and_wrapper()
    print("all ok")

