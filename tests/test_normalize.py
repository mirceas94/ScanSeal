"""Fixture tests for scanners/normalize.py (shapes match real scanner output)."""
import copy
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Finding, Severity
from scanners.normalize import FindingNormalizer

ROOT = r"C:\work\vulnapp"


def F(**kw):
    kw.setdefault("id", "")
    kw.setdefault("severity", Severity.MEDIUM)
    return Finding(**kw)


def run(findings, root=ROOT):
    n = FindingNormalizer(root)
    for f, phase in findings:
        n.add(copy.deepcopy(f), phase)
    return n.findings


regex_secret = F(type="Possible AWS Access Key detected", severity=Severity.HIGH, rule_id="secret.aws_key",
                 location=ROOT + r"\app.py:7", tool_source=["sast"], owasp_category="A05:2023 - Security Misconfiguration")
gitleaks_secret = F(type="Secret in git history: AWS", severity=Severity.CRITICAL, rule_id="gitleaks.aws-access-token",
                    location="app.py:7", tool_source=["sast"])
trivy_secret = F(id="TRIVY-SECRET-aws-access-key-id", type="Hardcoded secret: AWS Access Key ID", severity=Severity.CRITICAL,
                 location="app.py:7", tool_source=["Trivy"], remediation="Remove the secret from source, rotate it.")
cmd_inj = F(type="Possible command injection: shell execution", severity=Severity.HIGH, rule_id="configs.command-injection",
            location=ROOT + r"\app.py:15", tool_source=["sast"], remediation="Fix the issue identified at app.py:15")
pip_cve = F(id="PIP-PYSEC-2018-66", type="Vulnerable dependency: Flask (PYSEC-2018-66)", severity=Severity.MEDIUM,
            location="requirements.txt -> Flask==0.12.2", tool_source=["pip-audit"], cve_ids=["CVE-2018-1000656"])
trivy_cve = F(id="TRIVY-CVE-2018-1000656-flask", type="Vulnerable dependency: flask (CVE-2018-1000656)",
              severity=Severity.HIGH, location="requirements.txt -> flask@0.12.2", tool_source=["Trivy"],
              cve_ids=["CVE-2018-1000656"], cwe_ids=["CWE-20"], cvss_score=7.5)
trivy_cve2 = F(id="TRIVY-CVE-2019-1010083-flask", type="Vulnerable dependency: flask (CVE-2019-1010083)",
               severity=Severity.HIGH, location="requirements.txt -> flask@0.12.2", tool_source=["Trivy"],
               cve_ids=["CVE-2019-1010083"])
hdr_xfo = F(type="Missing Security Header - XFO", severity=Severity.LOW, location="http://127.0.0.1:8766",
            tool_source=["custom_header_checker"])
hdr_cto = F(type="Missing Security Header - CTO", severity=Severity.LOW, location="http://127.0.0.1:8766",
            tool_source=["custom_header_checker"])
zap_xfo = F(type="Missing Anti-clickjacking Header", severity=Severity.MEDIUM,
            location="http://127.0.0.1:8766/search (param: x-frame-options)", tool_source=["OWASP_ZAP"], cwe_ids=["CWE-1021"])
zap_xss_q = F(type="Cross Site Scripting (Reflected)", severity=Severity.HIGH,
              location="http://127.0.0.1:8766/search?q=1 (param: q)", tool_source=["OWASP_ZAP"], cwe_ids=["CWE-79"])
zap_xss_n = F(type="Cross Site Scripting (Reflected)", severity=Severity.HIGH,
              location="http://127.0.0.1:8766/search?name=1 (param: name)", tool_source=["OWASP_ZAP"], cwe_ids=["CWE-79"])
mock_xss = F(id="MOCK-001", type="Cross Site Scripting (Reflected)", severity=Severity.HIGH,
             location="http://127.0.0.1:8766/search (param: q)", tool_source=["ZAP_MOCK"])

zap_csp_wild = F(type="CSP: Wildcard Directive", severity=Severity.MEDIUM, location="http://127.0.0.1:8766/",
                 tool_source=["OWASP_ZAP"], cwe_ids=["CWE-693"])
zap_csp_inline = F(type="CSP: style-src unsafe-inline", severity=Severity.MEDIUM, location="http://127.0.0.1:8766/",
                   tool_source=["OWASP_ZAP"], cwe_ids=["CWE-693"])
zap_leak_a = F(type="Server Leaks Version Information", severity=Severity.LOW, location="http://127.0.0.1:8766/a",
               tool_source=["OWASP_ZAP"], cwe_ids=["CWE-497"])
zap_leak_b = F(type="Server Leaks Version Information", severity=Severity.LOW, location="http://127.0.0.1:8766/b",
               tool_source=["OWASP_ZAP"], cwe_ids=["CWE-497"])
semgrep_pickle = F(type="Unpickling untrusted data allows arbitrary code execution.", severity=Severity.HIGH,
                   location=ROOT + r"\app.py:30", tool_source=["sast"], rule_id="configs.pickle")

ALL = [(zap_csp_wild, "dast"), (zap_csp_inline, "dast"), (zap_leak_a, "dast"), (zap_leak_b, "dast"),
       (semgrep_pickle, "sast"),
(regex_secret, "sast"), (gitleaks_secret, "sast"), (cmd_inj, "sast"), (trivy_secret, "dependency"),
       (pip_cve, "dependency"), (trivy_cve, "dependency"), (trivy_cve2, "dependency"),
       (hdr_xfo, "network"), (hdr_cto, "network"), (zap_xfo, "dast"), (zap_xss_q, "dast"), (zap_xss_n, "dast"),
       (mock_xss, "dast")]


def test_all():
    out = run(ALL)
    # same secret from regex (absolute path), Gitleaks and Trivy (relative) -> 1, best severity
    sec = [f for f in out if f.cwe_ids == ["CWE-798"]]
    assert len(sec) == 1, [f.title for f in sec]
    assert sec[0].severity == Severity.CRITICAL and set(sec[0].tool_source) == {"sast", "Trivy"}
    assert sec[0].owasp_category == "A07:2021 - Identification and Authentication Failures"
    # pip-audit + Trivy same CVE -> 1; Trivy severity beats pip-audit placeholder; CVSS kept
    flask = [f for f in out if "CVE-2018-1000656" in f.cve_ids]
    assert len(flask) == 1 and set(flask[0].tool_source) == {"pip-audit", "Trivy"}
    assert flask[0].severity == Severity.HIGH and flask[0].cvss_score == 7.5
    assert flask[0].owasp_category == "A06:2021 - Vulnerable and Outdated Components"
    assert any("CVE-2019-1010083" in f.cve_ids for f in out)  # other CVE, same package: kept
    # header checker XFO + ZAP anti-clickjacking -> 1 (ZAP's Medium wins); CTO separate
    xfo = [f for f in out if "CWE-1021" in f.cwe_ids]
    assert len(xfo) == 1 and set(xfo[0].tool_source) == {"custom_header_checker", "OWASP_ZAP"}
    assert xfo[0].severity == Severity.MEDIUM
    cto = [f for f in out if f.title.endswith("CTO")]
    assert len(cto) == 1 and cto[0].severity == Severity.LOW
    # different ZAP alerts sharing a CWE on one origin stay apart; one alert on many pages -> 1
    assert len([f for f in out if f.title.startswith("CSP:")]) == 2
    assert len([f for f in out if f.title.startswith("Server Leaks")]) == 1
    assert [f for f in out if f.title.startswith("Unpickling")][0].cwe_ids == ["CWE-502"]
    # two ZAP params on one path -> 2; mock never merges with real
    assert len([f for f in out if "CWE-79" in f.cwe_ids and "ZAP_MOCK" not in f.tool_source]) == 2
    assert len([f for f in out if "ZAP_MOCK" in f.tool_source]) == 1
    # command injection: CWE-78 -> A03 (the scanner said A05:2023)
    ci = [f for f in out if "command injection" in f.title.lower()][0]
    assert ci.cwe_ids == ["CWE-78"] and ci.owasp_category == "A03:2021 - Injection"
    assert all(":2021 - " in f.owasp_category or not f.owasp_category for f in out)
    assert all(f.id.startswith("SA-") for f in out) and len({f.id for f in out}) == len(out)
    return out


def test_stable_ids():
    a = {f.title: f.id for f in run(ALL)}
    assert a == {f.title: f.id for f in run(ALL)}
    moved = []  # same project in another folder keeps its ids
    for f, ph in ALL:
        g = copy.deepcopy(f)
        g.location = g.location.replace(ROOT, r"D:\elsewhere\proj")
        moved.append((g, ph))
    assert a == {f.title: f.id for f in run(moved, r"D:\elsewhere\proj")}


if __name__ == "__main__":
    out = test_all()
    test_stable_ids()
    for f in out:
        print(f"{f.id} {f.severity.value:8} {','.join(f.cwe_ids):9} {f.owasp_category[:3]} {f.title[:45]} <- {f.tool_source}")
    print("all ok")
