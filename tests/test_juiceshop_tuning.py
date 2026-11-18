"""False positives seen on the Juice Shop run (6.3): bare-digit 'SSN', per-URL ZAP site-wide alerts."""
import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import requests
from scanners.data_types import Finding, Severity
from scanners.dast_scanner import DASTScanner, _luhn
from scanners.normalize import FindingNormalizer


def exposed(text):
    class R:
        pass
    r = R()
    r.text = text
    real, requests.get = requests.get, lambda *a, **k: r
    try:
        s = DASTScanner.__new__(DASTScanner)
        s.target_url = "http://127.0.0.1:1"
        return [f.type for f in asyncio.run(s.check_sensitive_data_exposure())]
    finally:
        requests.get = real


assert exposed("<script integrity='sha384-x' data='518890483 731092437'>") == []     # hashes, ids
assert exposed("ssn: 123-45-6789") == ["Sensitive Data Exposure - Ssn"]
assert exposed("card 4111 1111 1111 1111") == ["Sensitive Data Exposure - Credit Card"]
assert exposed("card 4111 1111 1111 1112") == []                                        # fails Luhn
assert _luhn("4111111111111111")

n = FindingNormalizer("")
for i in range(5):
    for t in ("Modern Web Application", "Cross-Domain Misconfiguration"):
        n.add(Finding(id="", type=t, severity=Severity.MEDIUM, location=f"http://127.0.0.1:3000/assets/{i}.js",
                      tool_source=["OWASP_ZAP"]), "dast")
assert len(n.findings) == 2, [f.title for f in n.findings]
print("ok")
