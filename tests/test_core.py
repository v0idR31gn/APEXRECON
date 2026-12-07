"""Unit tests for apexrecon.core modules."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from tests._stubs import install_missing_stubs

install_missing_stubs()

from apexrecon.core.colors import get_palette, strip_ansi
from apexrecon.core.config import ScanConfig, get_api_keys
from apexrecon.core.reporter import ReconReport
from apexrecon.core.target import is_ip_address, parse_target, validate_target


class TestColors(unittest.TestCase):
    def test_no_color_palette_and_strip_ansi(self) -> None:
        pal_plain = get_palette(no_color=True)
        self.assertEqual(pal_plain.red, "")
        self.assertEqual(pal_plain.reset, "")

        pal_color = get_palette(no_color=False)
        colored = f"{pal_color.green}OK{pal_color.reset}"
        self.assertEqual(strip_ansi(colored), "OK")


class TestTarget(unittest.TestCase):
    def test_parse_domain_ip_and_url(self) -> None:
        t1 = parse_target("example.com")
        self.assertEqual(t1.host, "example.com")
        self.assertEqual(t1.scheme, "https")
        self.assertFalse(t1.scheme_explicit)
        self.assertFalse(t1.is_ip)

        t2 = parse_target("http://localhost:8080/api")
        self.assertEqual(t2.host, "localhost")
        self.assertEqual(t2.port, 8080)
        self.assertEqual(t2.scheme, "http")
        self.assertTrue(t2.scheme_explicit)
        self.assertEqual(t2.base_url, "http://localhost:8080")

        t3 = parse_target("127.0.0.1")
        self.assertTrue(t3.is_ip)
        self.assertTrue(is_ip_address("2001:db8::1"))
        self.assertFalse(is_ip_address("not-an-ip"))

    def test_validate_target_accepts_non_200_http(self) -> None:
        target = parse_target("https://example.com")
        fake_resp = MagicMock(status_code=403)
        with patch("apexrecon.core.target.socket.gethostbyname", return_value="93.184.216.34"), patch(
            "apexrecon.core.target.requests.get", return_value=fake_resp
        ):
            res = validate_target(target, check_http=True)
        self.assertEqual(res["resolved_ip"], "93.184.216.34")
        self.assertEqual(res["http_status"], 403)


class TestConfig(unittest.TestCase):
    def test_api_keys_env_overrides_ini(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "config.ini"
            cfg_path.write_text("[API]\nvirustotal = from_ini\n", encoding="utf-8")
            with patch.dict(os.environ, {"APEXRECON_VT_API_KEY": "from_env"}, clear=False):
                keys = get_api_keys(config_path=cfg_path)
            self.assertEqual(keys["virustotal"], "from_env")

    def test_scan_config_proxies_and_wordlists(self) -> None:
        cfg = ScanConfig(proxy="http://127.0.0.1:8080")
        self.assertEqual(cfg.proxies, {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"})
        self.assertTrue(cfg.default_dir_wordlist.name == "dirlist.txt")
        self.assertTrue(cfg.default_admin_wordlist.name == "paths.txt")


class TestReporter(unittest.TestCase):
    def test_report_exports_json_md_html(self) -> None:
        report = ReconReport(target="example.com", profile="quick")
        report.add_section("dns", {"A": ["93.184.216.34"]})
        report.add_finding("headers", "Missing CSP", severity="medium", detail="No CSP", evidence="https://example.com")
        report.finalize(1.23)

        parsed = json.loads(report.to_json())
        self.assertEqual(parsed["tool"], "apexrecon")
        self.assertEqual(parsed["summary"]["severity_counts"]["medium"], 1)
        self.assertIn("# ApexRecon Recon Report: `example.com`", report.to_markdown())
        self.assertIn("Missing CSP", report.to_html())

        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "out.html"
            saved = report.save(str(out_file), fmt="html")
            self.assertTrue(saved.exists())
            self.assertIn("<!DOCTYPE html>", saved.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
