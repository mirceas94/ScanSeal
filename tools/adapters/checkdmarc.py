"""checkdmarc: passive DNS audit of SPF, DMARC, MTA-STS, and DNSSEC email security records.
Runs `checkdmarc -o <file> -t 10 --retries 2 <domain>` without SMTP/MX TLS probing so it
performs DNS queries only. Skips loopback targets and raw IP addresses."""

import ipaddress
import json
import os
from urllib.parse import urlparse

from scanners.auth_gate import is_loopback
from scanners.data_types import Severity
from tools.adapters import register, ToolAdapter


def _is_domain(host: str) -> bool:
    if not host or "." not in host or is_loopback(host):
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return True


def _tag_value(tags: dict, name: str) -> str:
    entry = tags.get(name)
    if isinstance(entry, dict):
        return str(entry.get("value") or "").strip().lower()
    return str(entry or "").strip().lower()


@register
class CheckdmarcAdapter(ToolAdapter):
    name = "checkdmarc"
    timeout = 90
    weight = 0.5
    env = {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}

    def applies(self, target):
        p = urlparse(target)
        host = (p.hostname or "").strip().lower().rstrip(".")
        return p.scheme in ("http", "https") and _is_domain(host)

    def build_cmd(self, exe, target, workdir):
        p = urlparse(target)
        self._domain = (p.hostname or "").strip().lower().rstrip(".")
        self._origin = f"{p.scheme}://{p.netloc}"
        self._out = os.path.join(workdir, "checkdmarc.json")
        return [exe, "-o", self._out, "-t", "10", "--retries", "2", self._domain]

    def parse(self, result, workdir):
        if not os.path.isfile(self._out):
            return []
        with open(self._out, encoding="utf-8") as fh:
            raw = json.load(fh)
        records = raw if isinstance(raw, list) else ([raw] if isinstance(raw, dict) else [])
        if not records or not isinstance(records[0], dict):
            return []
        data = records[0]
        domain = str(data.get("domain") or self._domain)
        out = []

        def add(title, sev, desc, param, fix, evidence="", cwe=(290,)):
            out.append(self.finding(
                title, sev, description=desc, url=self._origin, param=param,
                cwe=cwe, evidence=evidence[:300], remediation=fix,
                references=["https://domainaware.github.io/checkdmarc/"],
                rule_id="checkdmarc." + param,
            ))

        # --- DMARC ---
        dmarc = data.get("dmarc") or {}
        dmarc_rec = str(dmarc.get("record") or "")
        if dmarc.get("error") or dmarc.get("valid") is False:
            err = str(dmarc.get("error") or "No valid DMARC record found.")
            missing = not dmarc_rec or "no dmarc" in err.lower()
            add(
                f"DMARC record {'missing' if missing else 'invalid'} for {domain}",
                Severity.MEDIUM,
                f"DMARC validation failed for {domain}: {err}",
                "dmarc-missing" if missing else "dmarc-invalid",
                "Publish a valid _dmarc TXT record (for example: v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com) and move to p=reject after verifying legitimate senders.",
                evidence=dmarc_rec or err,
            )
        else:
            tags = dmarc.get("tags") or {}
            policy = _tag_value(tags, "p")
            sub_policy = _tag_value(tags, "sp")
            if policy == "none":
                add(
                    f"DMARC policy is monitoring-only (p=none) for {domain}",
                    Severity.MEDIUM,
                    f"The DMARC record for {domain} uses p=none, which only monitors reports and does not quarantine or reject spoofed emails.",
                    "dmarc-policy-none",
                    "Transition the DMARC policy from p=none to p=quarantine and then p=reject once legitimate mail sources pass SPF/DKIM alignment.",
                    evidence=dmarc_rec,
                )
            elif sub_policy == "none":
                add(
                    f"DMARC subdomain policy is monitoring-only (sp=none) for {domain}",
                    Severity.LOW,
                    f"Subdomains of {domain} use sp=none, allowing unauthenticated email claiming subdomain addresses.",
                    "dmarc-sp-none",
                    "Set sp=quarantine or sp=reject on the DMARC record (or omit sp so subdomains inherit p).",
                    evidence=dmarc_rec,
                )
            warns = [str(w) for w in (dmarc.get("warnings") or []) if w]
            if warns:
                add(
                    f"DMARC configuration warnings for {domain}",
                    Severity.LOW,
                    "; ".join(warns[:5]),
                    "dmarc-warnings",
                    "Review and tighten the DMARC TXT record tags reported by checkdmarc.",
                    evidence=dmarc_rec,
                )

        # --- SPF ---
        spf = data.get("spf") or {}
        spf_rec = str(spf.get("record") or "")
        if spf.get("error") or spf.get("valid") is False:
            err = str(spf.get("error") or "No valid SPF record found.")
            missing = not spf_rec or "does not have an spf" in err.lower()
            add(
                f"SPF record {'missing' if missing else 'invalid'} for {domain}",
                Severity.MEDIUM,
                f"SPF validation failed for {domain}: {err}",
                "spf-missing" if missing else "spf-invalid",
                "Publish a single valid SPF TXT record authorizing only legitimate sending hosts and ending in ~all or -all (or v=spf1 -all if the domain does not send mail).",
                evidence=spf_rec or err,
            )
        else:
            all_mech = str((spf.get("parsed") or {}).get("all") or "").strip().lower()
            if all_mech == "pass":
                add(
                    f"Overly permissive SPF record (+all) for {domain}",
                    Severity.HIGH,
                    f"The SPF record for {domain} ends with +all, authorizing any host on the internet to send email as {domain}.",
                    "spf-pass-all",
                    "Replace +all with -all (hard fail) or ~all (soft fail) so unauthorized senders are rejected.",
                    evidence=spf_rec,
                )
            elif all_mech == "neutral":
                add(
                    f"Permissive SPF default mechanism (?all) for {domain}",
                    Severity.LOW,
                    f"The SPF record for {domain} ends with ?all (neutral), which offers no spoofing protection.",
                    "spf-neutral-all",
                    "Change ?all to ~all or -all after verifying all legitimate mail servers are listed.",
                    evidence=spf_rec,
                )
            warns = [str(w) for w in (spf.get("warnings") or []) if w]
            if warns:
                add(
                    f"SPF configuration warnings for {domain}",
                    Severity.LOW,
                    "; ".join(warns[:5]),
                    "spf-warnings",
                    "Resolve the SPF record warnings (such as excessive DNS lookups or deprecated mechanisms).",
                    evidence=spf_rec,
                )

        # --- MTA-STS (only relevant when the domain actually receives mail via MX) ---
        mx = data.get("mx") or {}
        has_mx = bool(mx.get("hosts"))
        mta_sts = data.get("mta_sts") or {}
        if has_mx and mta_sts:
            if mta_sts.get("error") or mta_sts.get("valid") is False:
                add(
                    f"MTA-STS not configured for {domain}",
                    Severity.INFO,
                    f"{domain} publishes MX records but has no valid MTA-STS policy ({mta_sts.get('error') or 'missing'}).",
                    "mta-sts-missing",
                    "Publish an _mta-sts TXT record and HTTPS policy file at https://mta-sts.<domain>/.well-known/mta-sts.txt to enforce TLS for inbound mail.",
                    evidence=str(mta_sts.get("error") or ""),
                    cwe=(319,),
                )
            else:
                mode = str((mta_sts.get("policy") or {}).get("mode") or "").strip().lower()
                if mode in ("none", "testing"):
                    add(
                        f"MTA-STS policy is not enforcing ({mode}) for {domain}",
                        Severity.INFO,
                        f"MTA-STS policy for {domain} is set to mode={mode} instead of enforce.",
                        "mta-sts-not-enforced",
                        "Switch the MTA-STS policy mode to enforce once TLS reporting confirms clean delivery.",
                        evidence=f"mode: {mode}",
                        cwe=(319,),
                    )

        # --- DNSSEC ---
        if data.get("dnssec") is False:
            add(
                f"DNSSEC not enabled for {domain}",
                Severity.INFO,
                f"No DNSSEC DS record was found for {domain}, leaving DNS responses unsigned.",
                "dnssec-disabled",
                "Enable DNSSEC at your DNS host and publish the DS record with your domain registrar.",
                cwe=(345,),
            )

        return out
