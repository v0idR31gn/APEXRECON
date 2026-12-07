"""Web vulnerability & misconfiguration scanner (upgraded for apexrecon)."""

import concurrent.futures
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin

from ..core.colors import Palette
from ..core.config import ScanConfig
from ..core.http_client import build_session, safe_request
from ..core.reporter import ReconReport
from ..core.target import TargetInfo


def run_vuln_scanner(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
) -> Dict[str, Any]:
    """Run non-destructive web vulnerability and misconfiguration checks."""
    cfg = config or ScanConfig()
    pal = palette or Palette()
    session = build_session(cfg)

    base_url = target.https_url
    probe = safe_request(session, "GET", base_url, config=cfg)
    if probe is None and not target.scheme_explicit:
        base_url = f"http://{target.netloc}"
        probe = safe_request(session, "GET", base_url, config=cfg)

    if probe is None:
        err = {"url": base_url, "error": "Target unreachable over HTTP/HTTPS."}
        if not cfg.quiet:
            print(f"{pal.red}[-] Vulnerability scan aborted: {err['error']}{pal.reset}")
        if report:
            report.add_section("vuln_scan", err)
        return err

    findings: List[Dict[str, str]] = []

    def _record(severity: str, title: str, detail: str, evidence: str) -> None:
        findings.append(
            {
                "severity": severity,
                "title": title,
                "detail": detail,
                "evidence": evidence,
            }
        )

    def check_cors() -> None:
        resp = safe_request(
            session,
            "OPTIONS",
            base_url,
            config=cfg,
            headers={"Origin": "https://evil.apexrecon.test", "Access-Control-Request-Method": "GET"},
        )
        if not resp:
            return
        acao = resp.headers.get("Access-Control-Allow-Origin", "")
        acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()
        if "evil.apexrecon.test" in acao or (acao == "*" and acac == "true"):
            _record(
                "high",
                "Permissive CORS origin reflection / credentials with wildcard",
                f"Access-Control-Allow-Origin={acao!r}, Credentials={acac!r}",
                base_url,
            )

    def check_sensitive_files() -> None:
        probes: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
            (".env", "critical", ("DB_", "SECRET", "APP_KEY", "PASSWORD")),
            (".git/config", "high", ("[core]", "repositoryformatversion")),
            ("config.php.bak", "high", ("<?php", "DB_")),
            ("backup.sql", "high", ("CREATE TABLE", "INSERT INTO")),
        )
        for path, sev, sigs in probes:
            url = urljoin(base_url.rstrip("/") + "/", path)
            r = safe_request(session, "GET", url, config=cfg, allow_redirects=False)
            if r and r.status_code == 200 and any(s in r.text for s in sigs):
                _record(sev, f"Sensitive file exposed: /{path}", f"Matched signature at {url}", url)

    def check_directory_listing() -> None:
        for folder in ("/images/", "/uploads/", "/backup/", "/files/", "/static/"):
            url = urljoin(base_url.rstrip("/") + "/", folder.lstrip("/"))
            r = safe_request(session, "GET", url, config=cfg, allow_redirects=False)
            if r and r.status_code == 200 and "Index of /" in r.text:
                _record("low", "Directory listing enabled", f"Autoindex page at {url}", url)

    def check_http_methods() -> None:
        r = safe_request(session, "OPTIONS", base_url, config=cfg)
        if not r:
            return
        allow = r.headers.get("Allow", "")
        dangerous = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT") if m in allow.upper()]
        if dangerous:
            _record(
                "medium",
                f"Potentially dangerous HTTP methods allowed: {', '.join(dangerous)}",
                f"Allow header returned: {allow}",
                base_url,
            )

    def check_open_redirect() -> None:
        for path in ("/redirect?url=https://example.org", "/out?target=https://example.org"):
            url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
            r = safe_request(session, "GET", url, config=cfg, allow_redirects=False)
            if r and r.status_code in {301, 302, 307, 308}:
                loc = r.headers.get("Location", "")
                if "example.org" in loc:
                    _record("medium", "Potential Open Redirect", f"Redirects to {loc}", url)

    def check_reflected_xss_and_params() -> None:
        canary = "vrReflectProbe9182"
        url = f"{base_url.rstrip('/')}/?q={canary}"
        r = safe_request(session, "GET", url, config=cfg)
        if r and canary in r.text:
            _record(
                "info",
                "Query parameter reflected in HTTP response",
                "Probe value reflected verbatim in body; verify output encoding.",
                url,
            )

    def check_host_header_injection() -> None:
        r = safe_request(
            session,
            "GET",
            base_url,
            config=cfg,
            headers={"Host": "evil.apexrecon.test"},
            allow_redirects=False,
        )
        if r and (
            "evil.apexrecon.test" in r.text[:4096]
            or "evil.apexrecon.test" in r.headers.get("Location", "")
        ):
            _record(
                "medium",
                "Potential Host Header Injection",
                "Injected Host header value reflected in response or Location header.",
                base_url,
            )

    def check_sqli_error_signals() -> None:
        url = f"{base_url.rstrip('/')}/?id=1'"
        r = safe_request(session, "GET", url, config=cfg)
        if not r:
            return
        sql_errors = (
            "sql syntax",
            "mysql_fetch",
            "unclosed quotation",
            "pg_query",
            "sqlite3",
            "odbc sql",
        )
        low = r.text.lower()
        if any(err in low for err in sql_errors):
            _record(
                "high",
                "Possible SQL error disclosure / injection signal",
                "Database error string detected after single-quote probe.",
                url,
            )

    def check_js_secrets() -> None:
        js_urls = re.findall(r'<script[^>]+src=["\']([^"\']+\.js)["\']', probe.text, re.IGNORECASE)
        secret_re = re.compile(
            r"(?:api[_-]?key|secret|auth[_-]?token|aws_access_key_id)['\"]?\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]",
            re.IGNORECASE,
        )
        for js in js_urls[:15]:
            full_js = urljoin(base_url, js)
            r = safe_request(session, "GET", full_js, config=cfg)
            if r and secret_re.search(r.text):
                _record(
                    "medium",
                    "Potential hardcoded secret/API key in JavaScript",
                    f"Matched secret assignment pattern in {full_js}",
                    full_js,
                )

    def check_csrf_forms() -> None:
        forms = re.findall(r"<form\b[^>]*method=['\"]?post['\"]?[^>]*>.*?</form>", probe.text, re.IGNORECASE | re.DOTALL)
        for form in forms:
            if not re.search(r"(?:csrf|_token|authenticity_token)", form, re.IGNORECASE):
                _record(
                    "low",
                    "POST form without obvious CSRF token field",
                    "Inspect form submission protections manually.",
                    base_url,
                )
                break

    checks = [
        check_cors,
        check_sensitive_files,
        check_directory_listing,
        check_http_methods,
        check_open_redirect,
        check_reflected_xss_and_params,
        check_host_header_injection,
        check_sqli_error_signals,
        check_js_secrets,
        check_csrf_forms,
    ]

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] Vulnerability & Misconfiguration Scan: {pal.reset}{base_url}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(10, max(1, cfg.threads))) as pool:
        futures = [pool.submit(fn) for fn in checks]
        concurrent.futures.wait(futures)

    data = {"url": base_url, "checks_run": len(checks), "findings": findings}

    if not cfg.quiet:
        if findings:
            for item in findings:
                print(
                    f"{pal.red}[!] [{item['severity'].upper()}] {item['title']}: "
                    f"{pal.reset}{item['detail']}"
                )
        else:
            print(f"{pal.green}[+] No high-signal misconfigurations detected.{pal.reset}")

    if report:
        report.add_section("vuln_scan", data)
        for item in findings:
            report.add_finding(
                "vuln_scan",
                item["title"],
                severity=item["severity"],
                detail=item["detail"],
                evidence=item["evidence"],
            )

    return data
