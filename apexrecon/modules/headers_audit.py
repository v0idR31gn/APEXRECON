"""HTTP response headers, security header grading, and cookie attribute audit."""

from typing import Any, Dict, List, Optional

from ..core.colors import Palette
from ..core.config import ScanConfig
from ..core.http_client import build_session, safe_request
from ..core.reporter import ReconReport
from ..core.target import TargetInfo

SECURITY_HEADERS = {
    "Content-Security-Policy": ("medium", "Helps mitigate XSS and data injection attacks."),
    "Strict-Transport-Security": ("medium", "Enforces HTTPS connections (HSTS)."),
    "X-Content-Type-Options": ("low", "Prevents MIME-type sniffing (`nosniff`)."),
    "X-Frame-Options": ("low", "Protects against clickjacking."),
    "Referrer-Policy": ("info", "Controls referrer information sent across origins."),
    "Permissions-Policy": ("info", "Restricts browser APIs and features."),
}

INFO_LEAK_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator")


def analyze_headers(
    headers: Dict[str, str],
    set_cookie_headers: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Grade HTTP security headers, info leaks, and cookie security attributes."""
    lowered = {k.lower(): v for k, v in headers.items()}

    present_security: Dict[str, str] = {}
    missing_security: List[Dict[str, str]] = []
    for header, (severity, description) in SECURITY_HEADERS.items():
        val = lowered.get(header.lower())
        if val:
            present_security[header] = val
        else:
            missing_security.append(
                {"header": header, "severity": severity, "description": description}
            )

    info_leaks = {
        h: lowered[h.lower()] for h in INFO_LEAK_HEADERS if h.lower() in lowered
    }

    weak_cookies: List[str] = []
    cookies_to_check = list(set_cookie_headers or [])
    if not cookies_to_check and "set-cookie" in lowered:
        cookies_to_check = [lowered["set-cookie"]]

    for raw_cookie in cookies_to_check:
        c_lower = raw_cookie.lower()
        missing_flags = [
            flag
            for flag in ("secure", "httponly", "samesite")
            if flag not in c_lower
        ]
        if missing_flags:
            cookie_name = raw_cookie.split("=", 1)[0].strip()
            weak_cookies.append(
                f"{cookie_name} missing {', '.join(missing_flags)}"
            )

    score = max(0, 100 - len(missing_security) * 15 - len(weak_cookies) * 10)
    grade = (
        "A" if score >= 90 else
        "B" if score >= 75 else
        "C" if score >= 55 else
        "D" if score >= 35 else
        "F"
    )

    return {
        "headers": dict(headers),
        "present_security_headers": present_security,
        "missing_security_headers": missing_security,
        "info_leak_headers": info_leaks,
        "weak_cookies": weak_cookies,
        "security_score": score,
        "security_grade": grade,
    }


def fetch_and_audit_headers(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
) -> Dict[str, Any]:
    """Fetch HTTP headers from `target` and run the security header audit."""
    cfg = config or ScanConfig()
    pal = palette or Palette()
    session = build_session(cfg)

    url = target.https_url
    resp = safe_request(session, "GET", url, config=cfg)
    if resp is None and not target.scheme_explicit:
        url = f"http://{target.netloc}"
        resp = safe_request(session, "GET", url, config=cfg)

    if resp is None:
        err = {"url": url, "error": "Failed to fetch HTTP headers."}
        if not cfg.quiet:
            print(f"{pal.red}[-] {err['error']}{pal.reset}")
        if report:
            report.add_section("http_headers", err)
        return err

    raw_cookies: List[str] = []
    if hasattr(resp.raw, "headers") and hasattr(resp.raw.headers, "getlist"):
        raw_cookies = resp.raw.headers.getlist("Set-Cookie")

    audit = analyze_headers(dict(resp.headers), set_cookie_headers=raw_cookies)
    audit["url"] = resp.url
    audit["status_code"] = resp.status_code

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] HTTP Headers & Security Audit ({resp.url}):{pal.reset}")
        for key, value in audit["headers"].items():
            print(f"{pal.green}[+] {pal.cyan}{key}: {pal.reset}{value}")
        print(
            f"\n{pal.cyan}[*] Security Header Grade: {pal.bold}{audit['security_grade']}{pal.reset} "
            f"({audit['security_score']}/100)"
        )
        for item in audit["missing_security_headers"]:
            print(
                f"{pal.yellow}[!] Missing {item['header']} "
                f"({item['severity']}): {item['description']}{pal.reset}"
            )
        for cookie_issue in audit["weak_cookies"]:
            print(f"{pal.yellow}[!] Weak Cookie: {cookie_issue}{pal.reset}")

    if report:
        report.add_section("http_headers", audit)
        for item in audit["missing_security_headers"]:
            report.add_finding(
                "http_headers",
                f"Missing security header: {item['header']}",
                severity=item["severity"],
                detail=item["description"],
                evidence=resp.url,
            )
        for header_name, header_val in audit["info_leak_headers"].items():
            report.add_finding(
                "http_headers",
                f"Server technology exposed via {header_name}",
                severity="info",
                detail=f"Header value: {header_val}",
                evidence=f"{header_name}: {header_val}",
            )
        for cookie_issue in audit["weak_cookies"]:
            report.add_finding(
                "http_headers",
                "Cookie missing security attributes",
                severity="low",
                detail=cookie_issue,
                evidence=resp.url,
            )

    return audit
