"""Unit tests for apexrecon.cli orchestration, profiles, and batch mode."""

from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tests._stubs import install_missing_stubs

install_missing_stubs()

from apexrecon import cli


class TestCli(unittest.TestCase):
    def test_profile_resolution(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args(["example.com", "--profile", "passive"])
        mods = cli.resolve_selected_modules(args)
        self.assertEqual(mods, list(cli.PROFILE_MODULES["passive"]))

        args_flags = parser.parse_args(["example.com", "-dns", "-ssl"])
        self.assertEqual(cli.resolve_selected_modules(args_flags), ["ssl", "dns"])

    def test_batch_execution_without_output_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            targets_file = Path(tmpdir) / "targets.txt"
            targets_file.write_text("example.com\n# comment\n127.0.0.1\n", encoding="utf-8")
            def _fake_dns(target, config, palette, report):
                report.add_section("dns", {"host": target.host})
                return {"host": target.host}

            with patch("apexrecon.cli.validate_target", return_value={"resolved_ip": "127.0.0.1", "http_status": None}), patch(
                "apexrecon.cli.enumerate_dns", side_effect=_fake_dns
            ):
                rc = cli.main(
                    ["-f", str(targets_file), "--dns"]
                )

            self.assertEqual(rc, 0)
            self.assertEqual(Path(targets_file).read_text(encoding="utf-8").splitlines()[0], "example.com")

    def test_removed_runtime_and_output_options_are_not_accepted(self) -> None:
        parser = cli.build_parser()
        removed = (
            "--threads", "--timeout", "--wordlist", "--extensions", "--proxy",
            "--user-agent", "--rate-limit", "--insecure", "--no-live-probe",
            "-o", "--output", "--format", "--no-color", "-q", "--quiet",
            "-v", "--version",
        )
        for option in removed:
            with self.subTest(option=option), redirect_stderr(StringIO()):
                with self.assertRaises(SystemExit):
                    parser.parse_args(["example.com", option])


if __name__ == "__main__":
    unittest.main()
