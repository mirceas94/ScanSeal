"""The download context trusts the system store plus certifi's roots, and still verifies (VM run 7: a clean PC lacked
the Amazon root that epss.empiricalsecurity.com chains to)."""
import ssl
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import certifi

from backend import tls

ctx = tls.context()
assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname, "verification must stay on"
plain = ssl.create_default_context()
assert ctx.cert_store_stats()["x509_ca"] >= plain.cert_store_stats()["x509_ca"], "certifi's roots are added, none dropped"
assert ctx.cert_store_stats()["x509_ca"] >= 100, ctx.cert_store_stats()

# the Amazon Root CA 1 that signs epss.empiricalsecurity.com is in certifi's list
pem = Path(certifi.where()).read_text(encoding="ascii")
assert "Amazon Root CA 1" in pem

real = certifi.where
certifi.where = lambda: str(Path(__file__).parent / "does-not-exist.pem")      # unreadable: falls back, does not raise
fallback = tls.context()
certifi.where = real
assert fallback.verify_mode == ssl.CERT_REQUIRED
print("ok")
