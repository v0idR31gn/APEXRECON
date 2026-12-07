"""Unified Email Security Audit: SPF, DKIM, DMARC, and MX spoofing risk."""

import re
from typing import Any, Dict, List, Optional

import dns.resolver

from ..core.colors import Palette
from ..core.config import ScanConfig
from ..core.reporter import ReconReport
from ..core.target import TargetInfo

COMMON_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "mail", "dkim")
GENERIC_MX_PROVIDERS = (
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "yahoo.com",
    "aol.com",
    "zoho.com",
    "mail.com",
    "protonmail.com",
    "icloud.com",
)


def parse_dmarc_record(record: str) -> Dict[str, Any]:
    """Parse DMARC policy tags and reporting URIs from a TXT string."""
    tags: Dict[str, str] = {}
    for tag in ("v", "p", "sp", "pct", "fo", "rf", "ri", "adkim", "aspf"):
        match = re.search(rf"(?:^|;\s*){tag}=([^;]+)", record, re.IGNORECASE)
        if match:
            tags[tag] = match.group(1).strip()

    emails: List[str] = []
    links: List[str] = []
    for uri in re.findall(r"(?:rua|ruf)=([^;]+)", record, re.IGNORECASE):
        for item in uri.split(","):
            item = item.strip()
            if item.lower().startswith("mailto:"):
                emails.append(item[7:].split("!")[0])
            elif item:
                links.append(item)

    return {"raw": record, "tags": tags, "emails": emails, "links": links}


def evaluate_email_posture(
    spf_records: List[str],
    dmarc_record: Optional[str],
    mx_hosts: List[str],
    dkim_selectors_found: List[str],
) -> List[Dict[str, str]]:
    """Evaluate email spoofing risks from collected DNS email records."""
    issues: List[Dict[str, str]] = []

    if not spf_records:
        issues.append(
            {
                "severity": "medium",
                "title": "Missing SPF record",
                "detail": "No `v=spf1` TXT record found; domain is easier to spoof.",
            }
        )
    else:
        for spf in spf_records:
            if "+all" in spf:
                issues.append(
                    {
                        "severity": "high",
                        "title": "Permissive SPF `+all` policy",
                        "detail": f"SPF allows any sender (`+all`): {spf}",
                    }
                )
            elif "?all" in spf:
                issues.append(
                    {
                        "severity": "low",
                        "title": "Neutral SPF `?all` policy",
                        "detail": f"SPF uses neutral `?all` instead of `~all` or `-all`: {spf}",
                    }
                )

    if not dmarc_record:
        issues.append(
            {
                "severity": "medium",
                "title": "Missing DMARC record",
                "detail": "No `_dmarc` TXT record found; receivers lack spoofing enforcement guidance.",
            }
        )
    else:
        parsed = parse_dmarc_record(dmarc_record)
        policy = parsed["tags"].get("p", "").lower()
        if policy == "none":
            issues.append(
                {
                    "severity": "low",
                    "title": "DMARC policy set to monitoring only (`p=none`)",
                    "detail": "Consider moving to `p=quarantine` or `p=reject`.",
                }
            )

    if not dkim_selectors_found:
        issues.append(
            {
                "severity": "info",
                "title": "No common DKIM selectors detected",
                "detail": "Custom DKIM selectors may still exist outside the common selector list.",
            }
        )

    for mx in mx_hosts:
        if any(provider in mx.lower() for provider in GENERIC_MX_PROVIDERS):
            issues.append(
                {
                    "severity": "info",
                    "title": f"MX points to consumer/generic mail host: {mx}",
                    "detail": "Verify domain ownership and SPF/DMARC alignment.",
                }
            )

    return issues


def audit_email_security(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
) -> Dict[str, Any]:
    """Audit SPF, DMARC, common DKIM selectors, and MX records for `target`."""
    cfg = config or ScanConfig()
    pal = palette or Palette()

    resolver = dns.resolver.Resolver()
    resolver.timeout = cfg.timeout
    resolver.lifetime = cfg.timeout

    spf_records: List[str] = []
    try:
        for txt in resolver.resolve(target.host, "TXT"):
            val = "".join(s.decode("utf-8", errors="ignore") for s in txt.strings)
            if "v=spf1" in val.lower():
                spf_records.append(val)
    except Exception:
        pass

    dmarc_raw: Optional[str] = None
    dmarc_parsed: Optional[Dict[str, Any]] = None
    try:
        for txt in resolver.resolve(f"_dmarc.{target.host}", "TXT"):
            val = "".join(s.decode("utf-8", errors="ignore") for s in txt.strings)
            if "v=dmarc1" in val.lower():
                dmarc_raw = val
                dmarc_parsed = parse_dmarc_record(val)
                break
    except Exception:
        pass

    mx_hosts: List[str] = []
    try:
        mx_hosts = [
            str(r.exchange).rstrip(".") for r in resolver.resolve(target.host, "MX")
        ]
    except Exception:
        pass

    dkim_found: List[str] = []
    for selector in COMMON_DKIM_SELECTORS:
        try:
            answers = resolver.resolve(f"{selector}._domainkey.{target.host}", "TXT")
            if answers:
                dkim_found.append(selector)
        except Exception:
            continue

    issues = evaluate_email_posture(spf_records, dmarc_raw, mx_hosts, dkim_found)
    data = {
        "domain": target.host,
        "spf_records": spf_records,
        "dmarc": dmarc_parsed,
        "mx_hosts": mx_hosts,
        "dkim_selectors_found": dkim_found,
        "issues": issues,
    }

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] Email Security Audit (SPF/DKIM/DMARC/MX): {pal.reset}{target.host}")
        print(f"{pal.green}[+] {pal.cyan}SPF:   {pal.reset}{spf_records or 'None'}")
        print(f"{pal.green}[+] {pal.cyan}DMARC: {pal.reset}{dmarc_raw or 'None'}")
        print(f"{pal.green}[+] {pal.cyan}DKIM:  {pal.reset}{dkim_found or 'None of common selectors'}")
        print(f"{pal.green}[+] {pal.cyan}MX:    {pal.reset}{mx_hosts or 'None'}")
        for issue in issues:
            print(f"{pal.yellow}[!] [{issue['severity'].upper()}] {issue['title']}: {issue['detail']}{pal.reset}")

    if report:
        report.add_section("email_security", data)
        for issue in issues:
            report.add_finding(
                "email_security",
                issue["title"],
                severity=issue["severity"],
                detail=issue["detail"],
                evidence=target.host,
            )

    return data
