"""SslyzeAdapter parse test on JSON shaped like real `sslyze --json_out` output (no sslyze install needed)."""
import asyncio
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import tools.adapters.base as base
from scanners.data_types import Finding, Severity
from scanners.normalize import FindingNormalizer
from tools.adapters.sslyze import SslyzeAdapter

cs = lambda name, bits=256: {"cipher_suite": {"name": name, "key_size": bits}}
GOOD, OLD = ("TLS_AES_256_GCM_SHA384",), ("TLS_RSA_WITH_3DES_EDE_CBC_SHA",)
done = lambda res: {"status": "COMPLETED", "result": res}
proto = lambda ok, *names: done({"is_tls_version_supported": ok, "accepted_cipher_suites": [cs(n) for n in names]})
CERT = {"not_valid_before": "2020-01-01T00:00:00Z", "not_valid_after": "2021-01-01T00:00:00Z",
        "subject_alternative_name": {"dns_names": ["other.example"], "ip_addresses": []},
        "signature_hash_algorithm": {"name": "sha1"}, "public_key": {"algorithm": "RSAPublicKey", "key_size": 1024}}
SAMPLE = {"server_scan_results": [{"scan_status": "COMPLETED", "scan_result": {
    "ssl_2_0_cipher_suites": proto(False), "ssl_3_0_cipher_suites": proto(False),
    "tls_1_0_cipher_suites": proto(True, *OLD), "tls_1_1_cipher_suites": proto(False),
    "tls_1_2_cipher_suites": proto(True, *GOOD), "tls_1_3_cipher_suites": proto(True, *GOOD),
    "heartbleed": done({"is_vulnerable_to_heartbleed": True}),
    "openssl_ccs_injection": done({"is_vulnerable_to_ccs_injection": False}),
    "robot": done({"robot_result": "NOT_VULNERABLE_NO_ORACLE"}),
    "tls_compression": done({"supports_compression": False}),
    "session_renegotiation": done({"supports_secure_renegotiation": True}),
    "certificate_info": done({"certificate_deployments": [{
        "received_certificate_chain": [CERT],
        "path_validation_results": [{"was_validation_successful": False, "validation_error": "self signed"}]}]}),
    "http_headers": done({"strict_transport_security_header": None}),
    "tls_fallback_scsv": {"status": "NOT_SCHEDULED", "result": None}}}]}


def parse(sample):
    a = SslyzeAdapter()
    with tempfile.TemporaryDirectory() as d:
        a.build_cmd("sslyze", "https://shop.example:8443/", d)
        with open(a._out, "w") as f:
            json.dump(sample, f)
        return a.parse(subprocess.CompletedProcess([], 0, "", ""), d)


def test_findings():
    out = {f.rule_id.split(".", 1)[1]: f for f in parse(SAMPLE)}
    assert set(out) == {"TLS 1.0", "weak-ciphers", "heartbleed", "cert-expired", "cert-weak-key",
                        "cert-weak-signature", "cert-untrusted", "cert-hostname", "hsts"}
    assert out["heartbleed"].severity == Severity.CRITICAL and out["heartbleed"].cve_ids == ["CVE-2014-0160"]
    assert out["TLS 1.0"].location == "https://shop.example:8443 (param: TLS 1.0)"
    assert out["cert-expired"].cwe_ids == ["CWE-324"] and "3DES" in out["weak-ciphers"].description


def test_hsts_merges_with_header_check():
    hsts = [f for f in parse(SAMPLE) if f.rule_id == "sslyze.hsts"][0]
    mine = Finding(id="", severity=Severity.LOW, type="Missing Security Header - HSTS",
                   location="https://shop.example:8443", tool_source=["custom_header_checker"])
    n = FindingNormalizer()
    n.add(mine, "network")
    n.add(hsts, "network")
    assert len(n.findings) == 1 and set(n.findings[0].tool_source) == {"custom_header_checker", "sslyze"}


def test_connect_failure_is_not_zero_findings():
    try:
        parse({"server_scan_results": [{"scan_status": "ERROR_NO_CONNECTIVITY", "scan_result": None,
                                        "connectivity_error_trace": "refused"}]})
        raise AssertionError("no error")
    except Exception as e:
        assert "refused" in str(e)


def test_unreachable_host_gives_a_reason():
    """Found in the VM test: a DNS failure gave sslyze an empty result list and the scan said "list index out of range"."""
    a = SslyzeAdapter()
    with tempfile.TemporaryDirectory() as d:
        a.build_cmd("sslyze", "https://gone.example", d)
        with open(a._out, "w") as f:
            json.dump({"server_scan_results": []}, f)
        try:
            a.parse(subprocess.CompletedProcess([], 0, "", "Could not connect to gone.example: name not known"), d)
            raise AssertionError("no error")
        except Exception as e:
            assert "could not reach gone.example" in str(e) and "name not known" in str(e), e
        try:
            a.parse(subprocess.CompletedProcess([], 0, "", ""), d)
            raise AssertionError("no error")
        except Exception as e:
            assert "could not reach gone.example" in str(e) and "index" not in str(e), e


def test_http_target_skipped():
    real = base.resolve
    base.resolve = lambda spec: "sslyze"
    try:
        a = SslyzeAdapter()
        assert asyncio.run(a.run("http://example.com")) == [] and a.status["status"] == "skipped"
    finally:
        base.resolve = real


if __name__ == "__main__":
    for t in (test_findings, test_hsts_merges_with_header_check, test_connect_failure_is_not_zero_findings,
              test_unreachable_host_gives_a_reason, test_http_target_skipped):
        t()
    print("all ok")
