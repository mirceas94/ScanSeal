"""sslyze: TLS configuration and certificate checks for https targets.
Runs `sslyze host:port ... --json_out <file>` and reads the JSON from the work dir."""

import json
import os
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from scanners.data_types import Severity
from tools.adapters import register, ToolAdapter, ToolError

_PROTOCOLS = [  # result key, label, severity when still enabled
    ("ssl_2_0_cipher_suites", "SSL 2.0", Severity.HIGH), ("ssl_3_0_cipher_suites", "SSL 3.0", Severity.HIGH),
    ("tls_1_0_cipher_suites", "TLS 1.0", Severity.MEDIUM), ("tls_1_1_cipher_suites", "TLS 1.1", Severity.MEDIUM),
]
_WEAK_CIPHER = ("RC4", "3DES", "DES_", "NULL", "EXPORT", "ANON", "MD5")
_FLAGS = ["--certinfo", "--tlsv1_3", "--tlsv1_2", "--tlsv1_1", "--tlsv1", "--sslv3", "--sslv2",
          "--heartbleed", "--robot", "--openssl_ccs", "--reneg", "--compression", "--http_headers"]


def _ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _is_weak(cs) -> bool:
    return any(w in cs["name"].upper() for w in _WEAK_CIPHER) or cs.get("key_size", 256) < 112


@register
class SslyzeAdapter(ToolAdapter):
    name = "sslyze"
    timeout = 600
    weight = 0.5

    def applies(self, target):
        return urlparse(target).scheme == "https"

    def build_cmd(self, exe, target, workdir):
        p = urlparse(target)
        self._origin = f"https://{p.hostname}:{p.port or 443}"
        self._host = p.hostname
        self._out = os.path.join(workdir, "sslyze.json")
        return [exe, f"{p.hostname}:{p.port or 443}", *_FLAGS, "--json_out", self._out, "--quiet"]

    def parse(self, result, workdir):
        with open(self._out, encoding="utf-8") as fh:
            data = json.load(fh)
        if not data.get("server_scan_results"):
            # sslyze returns an empty list when it could not even resolve or reach the host (found in the VM test: a DNS
            # failure showed up as "list index out of range"); its reason is on stderr
            why = ((result.stderr or "").strip() or (result.stdout or "").strip())[-200:]
            raise ToolError(f"TLS connection failed: sslyze could not reach {self._host}" + (f" ({why})" if why else ""))
        scan = data["server_scan_results"][0]
        if scan.get("scan_status") != "COMPLETED" or not scan.get("scan_result"):
            raise ToolError(f"TLS connection failed: {scan.get('connectivity_error_trace') or scan.get('connectivity_status')}")
        r = scan["scan_result"]

        def ok(k):  # result dict of a completed check, else {}
            return (r.get(k) or {}).get("result") or {} if (r.get(k) or {}).get("status") == "COMPLETED" else {}

        out = []

        def add(title, sev, desc, cwe, param, fix="", cve=()):
            out.append(self.finding(title, sev, description=desc, url=self._origin, param=param, cwe=[cwe],
                                    vuln_ids=list(cve), remediation=fix, rule_id="sslyze." + param))

        # --- protocols and ciphers ---
        weak = set()
        for key, label, sev in _PROTOCOLS:
            if ok(key).get("is_tls_version_supported"):
                add(f"Obsolete protocol enabled: {label}", sev, f"The server accepts {label}, which has known weaknesses.",
                    327, label, f"Disable {label}; allow TLS 1.2 and 1.3 only.")
        for key in [k for k, _, _ in _PROTOCOLS] + ["tls_1_2_cipher_suites", "tls_1_3_cipher_suites"]:
            weak |= {c["cipher_suite"]["name"] for c in ok(key).get("accepted_cipher_suites", []) if _is_weak(c["cipher_suite"])}
        if weak:
            add("Weak cipher suites accepted", Severity.MEDIUM, "Weak ciphers accepted: " + ", ".join(sorted(weak)),
                327, "weak-ciphers", "Remove RC4, 3DES, export, NULL and anonymous cipher suites.")
        if not ok("tls_1_2_cipher_suites").get("is_tls_version_supported") and \
                not ok("tls_1_3_cipher_suites").get("is_tls_version_supported"):
            add("Modern TLS not supported", Severity.MEDIUM, "Neither TLS 1.2 nor TLS 1.3 is available.", 327,
                "no-modern-tls", "Enable TLS 1.2 and 1.3.")

        # --- known TLS vulnerabilities ---
        if ok("heartbleed").get("is_vulnerable_to_heartbleed"):
            add("Heartbleed (OpenSSL)", Severity.CRITICAL, "Server memory can be read remotely.", 126,
                "heartbleed", "Upgrade OpenSSL and rotate keys.", ["CVE-2014-0160"])
        if ok("openssl_ccs_injection").get("is_vulnerable_to_ccs_injection"):
            add("OpenSSL CCS injection", Severity.HIGH, "Vulnerable to man-in-the-middle via CCS injection.", 326,
                "ccs", "Upgrade OpenSSL.", ["CVE-2014-0224"])
        if str(ok("robot").get("robot_result", "")).startswith("VULNERABLE"):
            add("ROBOT attack", Severity.HIGH, "RSA key exchange leaks a decryption oracle.", 327, "robot",
                "Disable TLS_RSA key exchange; use ECDHE.", ["CVE-2017-13099"])
        if ok("tls_compression").get("supports_compression"):
            add("TLS compression enabled (CRIME)", Severity.MEDIUM, "Compression allows session-token recovery.", 310,
                "compression", "Disable TLS compression.", ["CVE-2012-4929"])
        reneg = ok("session_renegotiation")
        if reneg and not reneg.get("supports_secure_renegotiation"):
            add("Insecure TLS renegotiation", Severity.MEDIUM, "Secure renegotiation is not supported.", 319,
                "renegotiation", "Enable RFC 5746 secure renegotiation.", ["CVE-2009-3555"])

        # --- certificate ---
        deps = ok("certificate_info").get("certificate_deployments") or []
        if deps:
            dep = deps[0]
            cert = dep["received_certificate_chain"][0]
            now = datetime.now(timezone.utc)
            if _ts(cert["not_valid_after"]) < now:
                add("TLS certificate expired", Severity.HIGH, f"Expired on {cert['not_valid_after']}.", 324,
                    "cert-expired", "Renew the certificate.")
            elif _ts(cert["not_valid_after"]) < now + timedelta(days=30):
                add("TLS certificate expires soon", Severity.LOW, f"Expires on {cert['not_valid_after']}.", 324,
                    "cert-expiring", "Renew the certificate.")
            if _ts(cert["not_valid_before"]) > now:
                add("TLS certificate not yet valid", Severity.MEDIUM, f"Valid from {cert['not_valid_before']}.", 298,
                    "cert-not-yet-valid")
            pk = cert.get("public_key") or {}
            if pk.get("algorithm") == "RSAPublicKey" and pk.get("key_size", 4096) < 2048:
                add("Weak certificate key", Severity.HIGH, f"RSA key is only {pk['key_size']} bits.", 326,
                    "cert-weak-key", "Use an RSA key of at least 2048 bits or ECDSA P-256.")
            if (cert.get("signature_hash_algorithm") or {}).get("name") in ("md5", "sha1"):
                add("Certificate signed with a weak hash", Severity.MEDIUM, "Signature uses MD5 or SHA-1.", 328,
                    "cert-weak-signature", "Reissue with SHA-256 or better.")
            results = dep.get("path_validation_results") or []
            errs = [p.get("validation_error") or "" for p in results if not p.get("was_validation_successful")]
            # an expired cert fails validation everywhere; report "not trusted" only for other reasons
            if results and len(errs) == len(results) and not any("not valid at validation time" in e for e in errs):
                add("TLS certificate not trusted", Severity.MEDIUM,
                    "The certificate chain is not trusted by any major trust store (self-signed or unknown CA).", 295,
                    "cert-untrusted", "Use a certificate from a trusted CA.")
            san = cert.get("subject_alternative_name") or {}
            names = [n.lower() for n in san.get("dns_names", []) + san.get("ip_addresses", [])]
            host = self._host.lower()
            if not any(n == host or (n.startswith("*.") and host.endswith(n[1:])) for n in names):
                add("Certificate does not match the hostname", Severity.MEDIUM,
                    f"{self._host} is not in the certificate's subject alternative names.", 297,
                    "cert-hostname", "Issue a certificate that lists this hostname.")

        # --- HSTS (same title the header check uses, so the results merge) ---
        hh = ok("http_headers")
        if hh and not hh.get("strict_transport_security_header"):
            out.append(self.finding("Missing Security Header - HSTS", Severity.LOW, url=self._origin, cwe=[319],
                                    description="No Strict-Transport-Security header.", rule_id="sslyze.hsts",
                                    remediation="Send Strict-Transport-Security with a long max-age."))
        return out
