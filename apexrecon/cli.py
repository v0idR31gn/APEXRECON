"""Command-line interface and interactive runner for apexrecon."""

import argparse
from pathlib import Path
import signal
import sys
import time
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from . import APP_NAME, DISPLAY_NAME, VERSION
from .core.colors import Palette, get_palette
from .core.config import ScanConfig, get_api_keys
from .core.reporter import ReconReport
from .core.target import TargetInfo, parse_target, validate_target
from .modules.admin_finder import find_admin_panels
from .modules.dir_scanner import scan_directories
from .modules.dns_recon import enumerate_dns, reverse_dns_lookup, shared_dns_and_reverse_ip
from .modules.email_security import audit_email_security
from .modules.headers_audit import fetch_and_audit_headers
from .modules.ip_recon import lookup_ip_info
from .modules.passive_intel import fetch_wayback, query_urlscan
from .modules.port_scanner import scan_ports
from .modules.robots_sitemap import check_robots_and_sitemap
from .modules.social_osint import extract_social_and_emails
from .modules.ssl_tls import inspect_ssl_certificate
from .modules.subdomains import enumerate_subdomains
from .modules.tech_detect import detect_technologies
from .modules.vuln_scanner import run_vuln_scanner
from .modules.web_crawler import crawl_website
from .modules.whois_lookup import perform_whois

_FONT = {
    "A": ("01110", "10001", "10001", "11111", "10001", "10001", "10001"),
    "P": ("11110", "10001", "10001", "11110", "10000", "10000", "10000"),
    "E": ("11111", "10000", "10000", "11110", "10000", "10000", "11111"),
    "X": ("10001", "10001", "01010", "00100", "01010", "10001", "10001"),
    "R": ("11110", "10001", "10001", "11110", "10100", "10010", "10001"),
    "C": ("01111", "10000", "10000", "10000", "10000", "10000", "01111"),
    "O": ("01110", "10001", "10001", "10001", "10001", "10001", "01110"),
    "N": ("10001", "11001", "11001", "10101", "10011", "10011", "10001"),
}


def _build_banner() -> str:
    """Build a compact, outlined terminal wordmark without extra dependencies."""
    word = "APEXRECON"
    rows = []
    for y in range(7):
        row = []
        for letter in word:
            glyph = _FONT[letter]
            for x, active in enumerate(glyph[y]):
                if active == "0":
                    row.append(" ")
                    continue
                edge = any(
                    nx < 0 or nx >= 5 or ny < 0 or ny >= 7 or _FONT[letter][ny][nx] == "0"
                    for nx, ny in ((x - 1, y), (x + 1, y), (x, y - 1), (x, y + 1))
                )
                row.append("█" if edge else "░")
            row.append(" ")
        rows.append("".join(row).rstrip())
    return "\n".join(rows)


BANNER = _build_banner() + "\n\n     EXTERNAL ATTACK SURFACE INTELLIGENCE  ·  MAP THE EDGE"

PROFILE_MODULES: Dict[str, Tuple[str, ...]] = {
    "passive": (
        "ip",
        "whois",
        "dns",
        "reversedns",
        "shareddns",
        "email",
        "subdomains",
        "wayback",
        "urlscan",
    ),
    "quick": (
        "ip",
        "whois",
        "headers",
        "ssl",
        "dns",
        "email",
        "tech",
        "robots",
    ),
    "standard": (
        "ip",
        "whois",
        "headers",
        "ssl",
        "dns",
        "reversedns",
        "shareddns",
        "email",
        "subdomains",
        "tech",
        "robots",
        "crawl",
        "wayback",
        "urlscan",
        "social",
        "portscan",
    ),
    "deep": (
        "ip",
        "whois",
        "headers",
        "ssl",
        "dns",
        "reversedns",
        "shareddns",
        "email",
        "subdomains",
        "tech",
        "robots",
        "crawl",
        "wayback",
        "urlscan",
        "social",
        "dirscan",
        "portscan",
        "admin",
        "vulnscan",
    ),
}

PASSIVE_ONLY_MODULES = set(PROFILE_MODULES["passive"])


def print_banner(pal: Palette) -> None:
    """Display the apexrecon ASCII banner and metadata."""
    print(f"{pal.cyan}{BANNER}{pal.reset}")
    print(f"{pal.green}  -> {pal.yellow}Tool    : {pal.reset}{DISPLAY_NAME} ({APP_NAME})")
    print(f"{pal.green}  -> {pal.yellow}Version : {pal.reset}{VERSION}")
    print(f"{pal.green}  -> {pal.yellow}Notice  : {pal.reset}Authorized security testing & OSINT only")
    print("=" * 76)


def _handle_sigint(sig: int, frame: object) -> None:
    print("\n[!] Interrupted by user. Exiting cleanly.")
    raise SystemExit(130)


def build_parser() -> argparse.ArgumentParser:
    """Create and configure the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog=APP_NAME,
        allow_abbrev=False,
        description=f"{DISPLAY_NAME} ({APP_NAME}) - Modular web & attack surface reconnaissance.",
        epilog=(
            "Examples:\n"
            "  apexrecon example.com --profile quick\n"
            "  apexrecon example.com -dns -ssl\n"
            "  apexrecon -f targets.txt --profile passive"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument("target", nargs="?", help="Target domain, IP, or URL")
    parser.add_argument("-f", "--file", dest="target_file", help="File containing targets (one per line)")
    parser.add_argument(
        "--profile",
        choices=tuple(PROFILE_MODULES.keys()),
        help="Run a preset reconnaissance profile (passive, quick, standard, deep)",
    )
    parser.add_argument("--interactive", action="store_true", help="Launch interactive guided mode")

    # Recon module flags (preserving single-dash compatibility + modern long options)
    parser.add_argument("-ip", "--ip", action="store_true", help="IP geolocation & ASN lookup")
    parser.add_argument("-headers", "--headers", action="store_true", help="HTTP headers & security header grade")
    parser.add_argument("-whois", "--whois", action="store_true", help="WHOIS registration lookup")
    parser.add_argument("-ssl", "--ssl", action="store_true", help="SSL/TLS certificate & SAN inspection")
    parser.add_argument("-dns", "--dns", action="store_true", help="DNS record enumeration")
    parser.add_argument("-reversedns", "--reverse-dns", dest="reversedns", action="store_true", help="Reverse DNS lookup")
    parser.add_argument("-shareddns", "--shared-dns", dest="shareddns", action="store_true", help="Shared DNS & reverse IP neighbors")
    parser.add_argument("-subdomains", "--subdomains", action="store_true", help="Subdomain discovery, live probe & takeover check")
    parser.add_argument("-dmarc", "--email", dest="email", action="store_true", help="Email security audit (SPF, DKIM, DMARC, MX)")
    parser.add_argument("-crawl", "--crawl", action="store_true", help="Web crawler for links, scripts & forms")
    parser.add_argument("-robots", "--robots", action="store_true", help="Inspect robots.txt & sitemap.xml")
    parser.add_argument("-tech", "--tech", action="store_true", help="Technology stack & outdated version hints")
    parser.add_argument("-wayback", "--wayback", action="store_true", help="Fetch Wayback Machine historical URLs")
    parser.add_argument("-urlscan", "--urlscan", action="store_true", help="Query urlscan.io passive intelligence")
    parser.add_argument("-social", "--social", action="store_true", help="Extract social media links & emails")
    parser.add_argument("-dirscan", "--dirscan", action="store_true", help="Async directory/file brute-force")
    parser.add_argument("-portscan", "--portscan", action="store_true", help="Async TCP port scan with banner grabbing")
    parser.add_argument("-admin", "--admin", action="store_true", help="Admin login portal discovery")
    parser.add_argument("--vulnscan", action="store_true", help="Web vulnerability & misconfiguration checks")
    parser.add_argument("-all", "--all", action="store_true", help="Run all modules (equivalent to --profile deep)")

    # Essential scan selection options only. Runtime tuning and file export
    # controls are intentionally not exposed in the compact CLI.
    parser.add_argument("--ports", default="top100", help="Port spec: top100, top1000, all, or 80,443,8000-8010")

    return parser


def resolve_selected_modules(args: argparse.Namespace) -> List[str]:
    """Determine ordered list of module keys to execute from CLI args."""
    if args.all:
        return list(PROFILE_MODULES["deep"])
    if args.profile:
        return list(PROFILE_MODULES[args.profile])

    module_flags = (
        "ip",
        "whois",
        "headers",
        "ssl",
        "dns",
        "reversedns",
        "shareddns",
        "email",
        "subdomains",
        "tech",
        "robots",
        "crawl",
        "wayback",
        "urlscan",
        "social",
        "dirscan",
        "portscan",
        "admin",
        "vulnscan",
    )
    return [name for name in module_flags if getattr(args, name, False)]


def _build_dispatch(
    args: argparse.Namespace,
) -> Dict[str, Callable[[TargetInfo, ScanConfig, Palette, ReconReport], object]]:
    passive_mode = getattr(args, "profile", None) == "passive"

    return {
        "ip": lookup_ip_info,
        "whois": perform_whois,
        "headers": fetch_and_audit_headers,
        "ssl": inspect_ssl_certificate,
        "dns": enumerate_dns,
        "reversedns": reverse_dns_lookup,
        "shareddns": shared_dns_and_reverse_ip,
        "email": audit_email_security,
        "subdomains": lambda t, c, p, r: enumerate_subdomains(
            t, c, p, r, probe_live=not passive_mode, check_takeover=not passive_mode
        ),
        "tech": detect_technologies,
        "robots": check_robots_and_sitemap,
        "crawl": crawl_website,
        "wayback": fetch_wayback,
        "urlscan": query_urlscan,
        "social": extract_social_and_emails,
        "dirscan": lambda t, c, p, r: scan_directories(t, c, p, r),
        "portscan": scan_ports,
        "admin": find_admin_panels,
        "vulnscan": run_vuln_scanner,
    }


def run_target_scan(
    raw_target: str,
    selected_modules: Sequence[str],
    config: ScanConfig,
    palette: Palette,
    args: argparse.Namespace,
) -> ReconReport:
    """Execute selected modules against a single target and return a ReconReport."""
    target = parse_target(raw_target)
    profile_name = args.profile or ("deep" if args.all else "custom")
    report = ReconReport(target=target.raw, profile=profile_name)

    needs_http = any(m not in PASSIVE_ONLY_MODULES for m in selected_modules)
    validation = validate_target(
        target,
        check_http=needs_http,
        timeout=config.timeout,
        proxies=config.proxies,
        verify_ssl=config.verify_ssl,
    )
    report.add_section("target_validation", validation)

    if not config.quiet:
        print(
            f"\n{palette.green}[âœ“] Target: {palette.reset}{target.host} "
            f"(IP: {validation['resolved_ip']}"
            + (f", HTTP: {validation['http_status']}" if validation["http_status"] else "")
            + ")"
        )

    dispatch = _build_dispatch(args)
    start_ts = time.monotonic()
    for mod_name in selected_modules:
        runner = dispatch.get(mod_name)
        if runner:
            runner(target, config, palette, report)
    report.finalize(time.monotonic() - start_ts)

    if not config.quiet:
        counts = report.severity_counts()
        print(
            f"\n{palette.magenta}[*] Completed {target.host} in {report.duration_seconds}s | "
            f"Findings: {len(report.findings)} "
            f"(C:{counts['critical']} H:{counts['high']} M:{counts['medium']} L:{counts['low']} I:{counts['info']})"
            f"{palette.reset}"
        )

    return report


def _interactive_prompt(parser: argparse.ArgumentParser) -> argparse.Namespace:
    print("\nInteractive Mode:")
    target = input("  Enter target domain, IP, or URL: ").strip()
    print("  Select scan profile:")
    print("    1) quick    (IP, WHOIS, Headers, SSL, DNS, Email, Tech, Robots)")
    print("    2) passive  (OSINT only: IP, WHOIS, DNS, Subdomains, Wayback, urlscan.io)")
    print("    3) standard (Full recon + ports + crawl)")
    print("    4) deep     (All modules including dirscan, admin & vulnscan)")
    choice = input("  Choice [1-4, default=1]: ").strip() or "1"
    profile_map = {"1": "quick", "2": "passive", "3": "standard", "4": "deep"}
    profile = profile_map.get(choice, "quick")

    argv = [target, "--profile", profile]
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point for apexrecon."""
    signal.signal(signal.SIGINT, _handle_sigint)
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.interactive or (not args.target and not args.target_file):
        if argv is not None and not args.interactive:
            parser.print_help()
            return 2
        palette = get_palette()
        print_banner(palette)
        args = _interactive_prompt(parser)
    else:
        palette = get_palette()
        print_banner(palette)

    selected_modules = resolve_selected_modules(args)
    if not selected_modules:
        print(f"{palette.yellow}[!] No recon modules specified; defaulting to --profile quick.{palette.reset}")
        selected_modules = list(PROFILE_MODULES["quick"])

    targets: List[str] = []
    if args.target_file:
        tf = Path(args.target_file)
        if not tf.exists():
            print(f"{palette.red}[!] Target file not found: {tf}{palette.reset}", file=sys.stderr)
            return 1
        targets.extend(
            line.strip()
            for line in tf.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        )
    if args.target:
        targets.append(args.target)

    if not targets:
        parser.print_help()
        return 2

    config = ScanConfig(
        port_spec=args.ports,
        api_keys=get_api_keys(),
    )

    exit_code = 0
    for idx, raw_target in enumerate(targets):
        try:
            run_target_scan(raw_target, selected_modules, config, palette, args)
        except Exception as exc:
            exit_code = 1
            print(f"{palette.red}[-] Error scanning {raw_target}: {exc}{palette.reset}", file=sys.stderr)
            if idx == len(targets) - 1 and len(targets) == 1:
                return exit_code

    return exit_code
