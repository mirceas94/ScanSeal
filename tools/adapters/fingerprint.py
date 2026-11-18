"""Technology-fingerprint finding (title + origin); a site fingerprinted twice merges into one."""

from urllib.parse import urlsplit

from scanners.data_types import Severity
from tools.adapters.base import ToolAdapter

TITLE = "Technology fingerprint"
REMEDIATION = "Hide version details in server banners and error pages, and keep detected components patched."


class FingerprintAdapter(ToolAdapter):
    timeout = 300

    def tech_finding(self, url: str, techs):
        techs = sorted({t for t in techs if t}, key=str.lower)
        if not techs:
            return None
        u = urlsplit(url)
        origin = f"{u.scheme}://{u.netloc}{u.path.rstrip('/')}"
        return self.finding(TITLE, Severity.INFO, url=origin, remediation=REMEDIATION,
                            description="Detected technologies: " + ", ".join(techs),
                            evidence=", ".join(techs)[:300], rule_id=f"{self.name}.fingerprint")
