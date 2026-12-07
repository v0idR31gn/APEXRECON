"""Technology fingerprinting and software version/CVE exposure hints."""

import re
from typing import Any, Dict, List, Optional, Tuple

from bs4 import BeautifulSoup

from ..core.colors import Palette
from ..core.config import ScanConfig
from ..core.http_client import build_session, safe_request
from ..core.reporter import ReconReport
from ..core.target import TargetInfo

try:
    import builtwith  # type: ignore
except ImportError:  # pragma: no cover
    builtwith = None

LANGUAGE_PATTERNS = {
    "PHP": r"<\?php|\.php\b",
    "Python": r"\bpython\b|django|flask|fastapi",
    "Ruby": r"\bruby\b|rails",
    "Java": r"\bjava\b|\.jsp\b|jsessionid",
    "JavaScript / Node.js": r"javascript|express|next\.js|react",
    "ASP.NET": r"asp\.net|__viewstate|\.aspx\b",
}

OUTDATED_HINTS: Tuple[Tuple[str, str], ...] = (
    (r"Apache/2\.2\.", "Apache 2.2.x reached End-of-Life (check historical CVEs)"),
    (r"nginx/1\.(?:0|1[0-7])\.", "Legacy nginx 1.x version exposed in Server header"),
    (r"PHP/[57]\.", "PHP 5.x/7.x version exposed (check EOL status & CVEs)"),
    (r"OpenSSL/1\.0\.", "OpenSSL 1.0.x is End-of-Life"),
    (r"jQuery/1\.|jquery-1\.", "Legacy jQuery 1.x detected (known XSS CVEs such as CVE-2020-11022)"),
)


def detect_technologies(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
) -> Dict[str, Any]:
    """Fingerprint languages, frameworks, JS libraries, and exposed version hints."""
    cfg = config or ScanConfig()
    pal = palette or Palette()
    session = build_session(cfg)

    url = target.https_url
    resp = safe_request(session, "GET", url, config=cfg)
    if resp is None and not target.scheme_explicit:
        url = f"http://{target.netloc}"
        resp = safe_request(session, "GET", url, config=cfg)

    if resp is None:
        err = {"url": url, "error": "Unable to fetch target page."}
        if not cfg.quiet:
            print(f"{pal.red}[-] Tech detection failed: {err['error']}{pal.reset}")
        if report:
            report.add_section("tech_detect", err)
        return err

    html_content = resp.text
    languages = [
        lang
        for lang, pattern in LANGUAGE_PATTERNS.items()
        if re.search(pattern, html_content + " " + str(resp.headers), re.IGNORECASE)
    ]

    soup = BeautifulSoup(html_content, "html.parser")
    js_libs = sorted(
        {
            match.group(1)
            for script in soup.find_all("script", src=True)
            for match in [re.search(r"/(.*?)(?:\.min)?\.js(?:\?|$)", script["src"])]
            if match
        }
    )

    meta_generator = None
    gen_tag = soup.find("meta", attrs={"name": re.compile(r"^generator$", re.I)})
    if gen_tag and gen_tag.get("content"):
        meta_generator = gen_tag["content"]

    bw_tech: Dict[str, Any] = {}
    if builtwith is not None:
        try:
            bw_tech = builtwith.builtwith(url) or {}
        except Exception:
            bw_tech = {}

    server = resp.headers.get("Server", "Unknown")
    powered_by = resp.headers.get("X-Powered-By", "")
    fingerprint_blob = " ".join([server, powered_by, meta_generator or "", *js_libs])
    cve_hints = [
        hint for pattern, hint in OUTDATED_HINTS if re.search(pattern, fingerprint_blob, re.IGNORECASE)
    ]

    data = {
        "url": resp.url,
        "web_server": server,
        "powered_by": powered_by or None,
        "meta_generator": meta_generator,
        "languages": languages,
        "javascript_libraries": js_libs,
        "builtwith": bw_tech,
        "version_cve_hints": cve_hints,
    }

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] Technology Detection: {pal.reset}{resp.url}")
        print(f"{pal.green}[+] {pal.cyan}Web Server:     {pal.reset}{server}")
        if powered_by:
            print(f"{pal.green}[+] {pal.cyan}X-Powered-By:   {pal.reset}{powered_by}")
        if meta_generator:
            print(f"{pal.green}[+] {pal.cyan}Generator:      {pal.reset}{meta_generator}")
        print(f"{pal.green}[+] {pal.cyan}Languages:      {pal.reset}{', '.join(languages) if languages else 'None'}")
        if js_libs:
            print(f"{pal.green}[+] {pal.cyan}JS Libraries:   {pal.reset}{', '.join(js_libs[:15])}")
        if bw_tech:
            print(f"{pal.green}[+] {pal.cyan}BuiltWith:      {pal.reset}{bw_tech}")
        for hint in cve_hints:
            print(f"{pal.yellow}[!] Version Hint:   {hint}{pal.reset}")

    if report:
        report.add_section("tech_detect", data)
        for hint in cve_hints:
            report.add_finding(
                "tech_detect",
                "Potentially outdated software version detected",
                severity="medium",
                detail=hint,
                evidence=resp.url,
            )

    return data
