"""Unit tests for recon analysis and parsing functions across modules."""

import unittest

from tests._stubs import install_missing_stubs

install_missing_stubs()

from apexrecon.modules.dir_scanner import build_candidate_urls
from apexrecon.modules.email_security import evaluate_email_posture, parse_dmarc_record
from apexrecon.modules.headers_audit import analyze_headers
from apexrecon.modules.port_scanner import parse_port_spec
from apexrecon.modules.ssl_tls import parse_cert_expiry_days
from apexrecon.modules.subdomains import _extract_subdomains


class TestHeadersAudit(unittest.TestCase):
    def test_analyze_headers_grades_and_cookie_flags(self) -> None:
        audit = analyze_headers(
            {"Server": "nginx/1.24.0", "X-Frame-Options": "DENY"},
            set_cookie_headers=["session=abc; Path=/"],
        )
        self.assertEqual(audit["info_leak_headers"]["Server"], "nginx/1.24.0")
        self.assertIn("session missing secure, httponly, samesite", audit["weak_cookies"])
        self.assertGreaterEqual(len(audit["missing_security_headers"]), 5)
        self.assertIn(audit["security_grade"], {"D", "F"})


class TestEmailSecurity(unittest.TestCase):
    def test_parse_dmarc_and_evaluate_posture(self) -> None:
        raw = "v=DMARC1; p=none; rua=mailto:dmarc@example.com; pct=100"
        parsed = parse_dmarc_record(raw)
        self.assertEqual(parsed["tags"]["p"], "none")
        self.assertEqual(parsed["emails"], ["dmarc@example.com"])

        issues = evaluate_email_posture(
            spf_records=["v=spf1 +all"],
            dmarc_record=raw,
            mx_hosts=["aspmx.l.google.com"],
            dkim_selectors_found=[],
        )
        titles = [i["title"] for i in issues]
        self.assertTrue(any("+all" in t for t in titles))
        self.assertTrue(any("p=none" in t for t in titles))


class TestSubdomains(unittest.TestCase):
    def test_extract_subdomains(self) -> None:
        found = _extract_subdomains("api.example.com and *.dev.example.com", "example.com")
        self.assertEqual(found, {"api.example.com", "dev.example.com"})


class TestPortsDirsAndSsl(unittest.TestCase):
    def test_parse_port_spec(self) -> None:
        self.assertEqual(len(parse_port_spec("top100")), 100)
        self.assertEqual(parse_port_spec("80,443,8000-8002"), [80, 443, 8000, 8001, 8002])
        with self.assertRaises(ValueError):
            parse_port_spec("70000")

    def test_build_candidate_urls(self) -> None:
        urls = build_candidate_urls("https://example.com", ["#comment", "admin", "/login"], extensions=["php"])
        self.assertEqual(
            urls,
            [
                "https://example.com/admin",
                "https://example.com/admin.php",
                "https://example.com/login",
                "https://example.com/login.php",
            ],
        )

    def test_parse_cert_expiry_days(self) -> None:
        days = parse_cert_expiry_days("Dec 31 23:59:59 2099 GMT")
        self.assertIsNotNone(days)
        self.assertGreater(days, 1000)


if __name__ == "__main__":
    unittest.main()
