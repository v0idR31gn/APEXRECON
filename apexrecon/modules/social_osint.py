"""Social media profile and email OSINT extractor."""

import re
from typing import Any, Dict, List, Optional

from ..core.colors import Palette
from ..core.config import ScanConfig
from ..core.http_client import build_session, safe_request
from ..core.reporter import ReconReport
from ..core.target import TargetInfo

SOCIAL_PATTERN = re.compile(
    r"https?://(?:www\.)?(?:github\.com|gitlab\.com|linkedin\.com|twitter\.com|x\.com|facebook\.com|instagram\.com|youtube\.com|discord\.gg|t\.me)/[^\"'<>\s]+",
    re.IGNORECASE,
)
EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)


def extract_social_and_emails(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
) -> Dict[str, Any]:
    """Extract social media links and email addresses from target landing page."""
    cfg = config or ScanConfig()
    pal = palette or Palette()
    session = build_session(cfg)

    url = target.https_url
    resp = safe_request(session, "GET", url, config=cfg)
    if resp is None and not target.scheme_explicit:
        url = f"http://{target.netloc}"
        resp = safe_request(session, "GET", url, config=cfg)

    if resp is None:
        err = {"url": url, "error": "Unable to fetch page for social/email OSINT."}
        if report:
            report.add_section("social_osint", err)
        return err

    social_links: List[str] = sorted(set(SOCIAL_PATTERN.findall(resp.text)))
    emails: List[str] = sorted(set(EMAIL_PATTERN.findall(resp.text)))

    data = {"url": resp.url, "social_links": social_links, "emails": emails}

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] Social Media & Email OSINT: {pal.reset}{resp.url}")
        print(f"{pal.green}[+] {pal.cyan}Social Links ({len(social_links)}):{pal.reset}")
        for link in social_links:
            print(f"    {link}")
        print(f"{pal.green}[+] {pal.cyan}Emails ({len(emails)}):{pal.reset}")
        for email in emails:
            print(f"    {email}")

    if report:
        report.add_section("social_osint", data)

    return data
