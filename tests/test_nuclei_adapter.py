"""NucleiAdapter test on JSONL shaped like real `nuclei -jsonl` output (no nuclei install needed)."""
import json
import os
import subprocess
import sys
import tempfile
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Finding, Severity
from scanners.normalize import FindingNormalizer
import tools.adapters.nuclei as nuclei_mod
from tools.adapters import ToolError
from tools.adapters.nuclei import NucleiAdapter

real_has_templates = nuclei_mod.has_templates
nuclei_mod.has_templates = lambda: True       # the other tests do not depend on templates on this machine

HEADERS = {"template-id": "http-missing-security-headers", "matcher-name": "content-security-policy",
           "matched-at": "http://127.0.0.1:8766",
           "info": {"name": "HTTP Missing Security Headers", "severity": "info", "description": "Missing headers.\n",
                    "classification": {"cve-id": None, "cwe-id": ["cwe-693"]}}}
CVE = {"template-id": "CVE-2021-1234", "matched-at": "http://127.0.0.1:8766/admin?x=1", "extracted-results": ["v1.2"],
       "info": {"name": "Demo CMS RCE", "severity": "critical", "remediation": "Upgrade to 1.3",
                "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2021-1234"],
                "classification": {"cve-id": ["CVE-2021-1234"], "cwe-id": ["cwe-94"], "cvss-score": 9.8}}}


def parse(*lines):
    a = NucleiAdapter()
    with tempfile.TemporaryDirectory() as d:
        a.build_cmd("nuclei", "http://127.0.0.1:8766", d)
        with open(a._out, "w") as f:
            f.write("\n".join(json.dumps(x) for x in lines) + "\n")
        return a.parse(subprocess.CompletedProcess([], 0, "", ""), d)


def test_parse():
    h, c = parse(HEADERS, CVE)
    assert h.severity == Severity.INFO and h.title == "HTTP Missing Security Headers (content-security-policy)"
    assert h.cwe_ids == ["CWE-693"] and h.location == "http://127.0.0.1:8766"
    assert c.severity == Severity.CRITICAL and c.cve_ids == ["CVE-2021-1234"] and c.cwe_ids == ["CWE-94"]
    assert c.cvss_score == 9.8 and c.remediation == "Upgrade to 1.3" and c.evidence == "v1.2"


def test_no_matches_means_no_output_file():
    a = NucleiAdapter()
    with tempfile.TemporaryDirectory() as d:
        a.build_cmd("nuclei", "http://x", d)
        assert a.parse(subprocess.CompletedProcess([], 0, "", ""), d) == []


def test_missing_csp_header_merges_with_header_check():
    nuc = parse(HEADERS)[0]
    mine = Finding(id="", severity=Severity.LOW, type="Missing Security Header - CSP",
                   location="http://127.0.0.1:8766", tool_source=["custom_header_checker"])
    n = FindingNormalizer()
    n.add(mine, "network")
    n.add(nuc, "dast")
    assert len(n.findings) == 1 and set(n.findings[0].tool_source) == {"custom_header_checker", "nuclei"}


def test_profiles():
    std = NucleiAdapter(SimpleNamespace(profile="standard"))
    deep = NucleiAdapter(SimpleNamespace(profile="deep"))
    cs, cd = std.build_cmd("nuclei", "http://h", "."), deep.build_cmd("nuclei", "http://h", ".")
    assert "-tags" in cs and "-tags" not in cd and "-ni" in cs
    assert cs[cs.index("-severity") + 1] == "low,medium,high,critical" and "info" in cd[cd.index("-severity") + 1]
    assert cs[cs.index("-etags") + 1] == "dos,fuzz,bruteforce,intrusive"
    assert std.timeout == 1800 and deep.timeout == 3600


def test_detected_tech_tags_standard_only():
    logs = []
    ctx = SimpleNamespace(log=logs.append)
    # Standard: unions _STANDARD_TAGS with valid detected_tech and logs
    std_cfg = SimpleNamespace(profile="standard", detected_tech=["nginx", "wordpress", "cve", "-evil", "foo;bar"])
    cs = NucleiAdapter(std_cfg, ctx=ctx).build_cmd("nuclei", "http://h", ".")
    tags = cs[cs.index("-tags") + 1].split(",")
    assert tags == ["exposure", "misconfig", "cve", "takeover", "default-login", "tech", "nginx", "wordpress"], tags
    assert any("nginx" in m and "wordpress" in m for m in logs), logs

    # Deep: NEVER passes -tags even when detected_tech is populated
    deep_cfg = SimpleNamespace(profile="deep", detected_tech=["nginx", "wordpress"])
    cd = NucleiAdapter(deep_cfg, ctx=ctx).build_cmd("nuclei", "http://h", ".")
    assert "-tags" not in cd, cd

    # Empty fallback: unchanged _STANDARD_TAGS
    empty_cfg = SimpleNamespace(profile="standard", detected_tech=[])
    ce = NucleiAdapter(empty_cfg).build_cmd("nuclei", "http://h", ".")
    assert ce[ce.index("-tags") + 1] == "exposure,misconfig,cve,takeover,default-login,tech"


def test_no_templates_says_where_to_get_them():
    """Found in the VM test: a clean install has no templates and nuclei failed with "no templates provided for scan"."""
    nuclei_mod.has_templates = lambda: False
    try:
        NucleiAdapter().build_cmd("nuclei", "http://h", ".")
        raise AssertionError("no error")
    except ToolError as e:
        assert "Databases and templates" in str(e) and "Refresh" in str(e), e
    finally:
        nuclei_mod.has_templates = lambda: True


def test_has_templates_looks_for_yaml_files():
    home = os.environ.get("USERPROFILE"), os.environ.get("HOME")
    with tempfile.TemporaryDirectory() as d:
        os.environ["USERPROFILE"] = os.environ["HOME"] = d
        try:
            assert real_has_templates() is False                                  # no folder
            os.makedirs(os.path.join(d, "nuclei-templates", "http"))
            assert real_has_templates() is False                                  # folder without templates
            open(os.path.join(d, "nuclei-templates", "http", "a.yaml"), "w").close()
            assert real_has_templates() is True
        finally:
            for k, v in zip(("USERPROFILE", "HOME"), home):
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


if __name__ == "__main__":
    for t in (test_parse, test_no_matches_means_no_output_file, test_missing_csp_header_merges_with_header_check,
              test_profiles, test_detected_tech_tags_standard_only, test_no_templates_says_where_to_get_them,
              test_has_templates_looks_for_yaml_files):
        t()
    print("all ok")
