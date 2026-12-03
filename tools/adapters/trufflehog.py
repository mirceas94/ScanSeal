"""TruffleHog: detector-based secret scanning of the source folder (800+ credential types).
Always runs with --no-verification: verifying a secret means sending it to the issuing service
(GitHub, AWS, ...), and a security scan must not leak what it finds. The secret itself is masked in findings."""

import json
import os

from scanners.data_types import Severity
from tools.adapters import register, ToolAdapter

_EXCLUDE = [r"(^|[\/])\.git([\/]|$)", r"(^|[\/])node_modules([\/]|$)", r"(^|[\/])\.?venv([\/]|$)",
            r"(^|[\/])site-packages([\/]|$)", r"(^|[\/])__pycache__([\/]|$)"]


def mask(secret: str) -> str:
    return secret[:4] + "*" * 8 if len(secret) > 8 else "*" * 8


@register
class TrufflehogAdapter(ToolAdapter):
    name = "trufflehog"
    min_profile = "standard"  # second secret engine complementing fast Gitleaks in Quick
    timeout = 900

    def build_cmd(self, exe, target, workdir):
        ex = os.path.join(workdir, "exclude.txt")
        with open(ex, "w", encoding="utf-8") as fh:
            fh.write("\n".join(_EXCLUDE) + "\n")
        return [exe, "filesystem", target, "--json", "--no-verification", "--no-update", "--no-color",
                "--concurrency", "4", "--exclude-paths", ex]

    def parse(self, result, workdir):
        findings = []
        for line in result.stdout.splitlines():
            if not line.startswith("{"):
                continue
            d = json.loads(line)
            if "DetectorName" not in d:
                continue
            fs = d["SourceMetadata"]["Data"].get("Filesystem") or {}
            raw = d.get("Raw") or ""
            findings.append(self.finding(
                f"Hardcoded secret: {d['DetectorName']}", Severity.HIGH, file=fs.get("file"), line=fs.get("line"),
                cwe=[798], description=(d.get("DetectorDescription") or "").strip() or "Credential committed to source.",
                evidence=f"{d['DetectorName']} credential {mask(raw)}",
                remediation="Revoke and rotate the credential, remove it from the code and load it from a secret store."
                            + (f" Guide: {d['ExtraData']['rotation_guide']}" if (d.get("ExtraData") or {}).get("rotation_guide") else ""),
                rule_id="trufflehog." + d["DetectorName"]))
        return findings
