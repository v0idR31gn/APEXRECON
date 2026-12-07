"""Admin and authentication portal discovery."""

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

from tqdm import tqdm

from ..core.colors import Palette
from ..core.config import ScanConfig
from ..core.http_client import build_session, safe_request
from ..core.reporter import ReconReport
from ..core.target import TargetInfo


def find_admin_panels(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
) -> Dict[str, Any]:
    """Scan common administrative login paths against `target`."""
    cfg = config or ScanConfig()
    pal = palette or Palette()
    paths_file = Path(cfg.default_admin_wordlist)

    if not paths_file.exists():
        err = {"error": f"Admin paths wordlist not found: {paths_file}"}
        if report:
            report.add_section("admin_finder", err)
        return err

    raw_paths = [
        line.strip().lstrip("/")
        for line in paths_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    base_url = target.https_url.rstrip("/") + "/"
    session = build_session(cfg)

    found: List[Dict[str, Any]] = []
    redirects: List[Dict[str, Any]] = []

    def _probe(path: str) -> Optional[Dict[str, Any]]:
        full_url = urljoin(base_url, path)
        resp = safe_request(session, "GET", full_url, config=cfg, allow_redirects=False)
        if not resp:
            return None
        if resp.status_code in {200, 401}:
            return {"url": full_url, "status": resp.status_code, "kind": "panel"}
        if resp.status_code in {301, 302}:
            return {
                "url": full_url,
                "status": resp.status_code,
                "location": resp.headers.get("Location", ""),
                "kind": "redirect",
            }
        return None

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] Admin Panel Discovery: {pal.reset}{base_url}")

    with ThreadPoolExecutor(max_workers=max(1, cfg.threads)) as executor:
        futures = [executor.submit(_probe, p) for p in raw_paths]
        for fut in tqdm(
            as_completed(futures),
            total=len(futures),
            desc="Admin Finder",
            unit="path",
            disable=cfg.quiet,
            leave=False,
        ):
            res = fut.result()
            if not res:
                continue
            if res["kind"] == "panel":
                found.append(res)
            else:
                redirects.append(res)

    data = {
        "url": base_url,
        "checked": len(raw_paths),
        "found_panels": found,
        "redirect_panels": redirects[:25],
    }

    if not cfg.quiet:
        if found:
            for item in found:
                print(f"{pal.green}[+] [{item['status']}] Potential Admin Panel: {item['url']}{pal.reset}")
        else:
            print(f"{pal.yellow}[-] No direct 200/401 admin panels detected.{pal.reset}")

    if report:
        report.add_section("admin_finder", data)
        for item in found:
            report.add_finding(
                "admin_finder",
                f"Potential admin portal exposed ({item['status']})",
                severity="low",
                detail=f"Admin path returned HTTP {item['status']}.",
                evidence=item["url"],
            )

    return data
