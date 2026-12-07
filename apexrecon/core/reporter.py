"""Structured reconnaissance report collection and multi-format exporters."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import html
import json
from pathlib import Path
from typing import Any, Dict, List

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    """A single security or reconnaissance observation."""

    module: str
    title: str
    severity: str = "info"
    detail: str = ""
    evidence: str = ""

    def normalized_severity(self) -> str:
        sev = self.severity.lower().strip()
        return sev if sev in SEVERITY_ORDER else "info"


@dataclass
class ReconReport:
    """Aggregates module outputs and findings for a target scan."""

    target: str
    profile: str = "custom"
    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    completed_at: str = ""
    duration_seconds: float = 0.0
    sections: Dict[str, Any] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)

    def add_section(self, name: str, data: Any) -> None:
        """Record structured output from a reconnaissance module."""
        self.sections[name] = data

    def add_finding(
        self,
        module: str,
        title: str,
        severity: str = "info",
        detail: str = "",
        evidence: str = "",
    ) -> None:
        """Append a Finding to the report."""
        self.findings.append(
            Finding(
                module=module,
                title=title,
                severity=severity.lower().strip(),
                detail=detail,
                evidence=evidence,
            )
        )

    def finalize(self, duration_seconds: float) -> None:
        """Mark the report complete with elapsed timing."""
        self.completed_at = datetime.now(timezone.utc).isoformat()
        self.duration_seconds = round(duration_seconds, 2)

    def severity_counts(self) -> Dict[str, int]:
        """Return count of findings per severity level."""
        counts = {level: 0 for level in SEVERITY_ORDER}
        for finding in self.findings:
            counts[finding.normalized_severity()] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        """Convert report to a JSON-serializable dictionary."""
        return {
            "tool": "apexrecon",
            "target": self.target,
            "profile": self.profile,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration_seconds": self.duration_seconds,
            "summary": {
                "total_findings": len(self.findings),
                "severity_counts": self.severity_counts(),
                "modules_run": list(self.sections.keys()),
            },
            "findings": [asdict(f) for f in self.findings],
            "sections": self.sections,
        }

    def to_json(self) -> str:
        """Serialize report as formatted JSON."""
        return json.dumps(self.to_dict(), indent=2, default=str)

    def to_markdown(self) -> str:
        """Render report as GitHub-flavored Markdown."""
        counts = self.severity_counts()
        lines = [
            f"# ApexRecon Recon Report: `{self.target}`",
            "",
            f"- **Profile:** `{self.profile}`",
            f"- **Started:** {self.started_at}",
            f"- **Completed:** {self.completed_at or 'N/A'}",
            f"- **Duration:** {self.duration_seconds}s",
            "",
            "## Findings Summary",
            "",
            "| Critical | High | Medium | Low | Info | Total |",
            "|---:|---:|---:|---:|---:|---:|",
            f"| {counts['critical']} | {counts['high']} | {counts['medium']} | {counts['low']} | {counts['info']} | {len(self.findings)} |",
            "",
        ]

        if self.findings:
            lines.append("## Findings")
            lines.append("")
            sorted_findings = sorted(
                self.findings, key=lambda f: SEVERITY_ORDER.get(f.normalized_severity(), 99)
            )
            for f in sorted_findings:
                lines.append(
                    f"- **[{f.normalized_severity().upper()}]** (`{f.module}`) {f.title}"
                )
                if f.detail:
                    lines.append(f"  - {f.detail}")
                if f.evidence:
                    lines.append(f"  - Evidence: `{f.evidence}`")
            lines.append("")

        lines.append("## Module Results")
        lines.append("")
        for name, data in self.sections.items():
            lines.append(f"### {name}")
            lines.append("")
            lines.append("```json")
            lines.append(json.dumps(data, indent=2, default=str))
            lines.append("```")
            lines.append("")

        return "\n".join(lines)

    def to_html(self) -> str:
        """Render report as a standalone dark-themed HTML document."""
        counts = self.severity_counts()
        sorted_findings = sorted(
            self.findings, key=lambda f: SEVERITY_ORDER.get(f.normalized_severity(), 99)
        )

        finding_rows = []
        for f in sorted_findings:
            sev = f.normalized_severity()
            finding_rows.append(
                "<tr>"
                f"<td><span class='badge badge-{html.escape(sev)}'>{html.escape(sev.upper())}</span></td>"
                f"<td>{html.escape(f.module)}</td>"
                f"<td>{html.escape(f.title)}</td>"
                f"<td>{html.escape(f.detail)}</td>"
                f"<td><code>{html.escape(f.evidence)}</code></td>"
                "</tr>"
            )
        findings_html = "\n".join(finding_rows) or (
            "<tr><td colspan='5'>No security findings recorded.</td></tr>"
        )

        sections_html = []
        for name, data in self.sections.items():
            pretty = html.escape(json.dumps(data, indent=2, default=str))
            sections_html.append(
                f"<details open><summary>{html.escape(name)}</summary>"
                f"<pre>{pretty}</pre></details>"
            )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>ApexRecon Recon Report - {html.escape(self.target)}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0d1117; color: #e6edf3; margin: 2rem; }}
    h1, h2 {{ color: #58a6ff; }}
    .meta {{ color: #8b949e; margin-bottom: 1.5rem; }}
    .cards {{ display: flex; gap: 1rem; flex-wrap: wrap; margin-bottom: 1.5rem; }}
    .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 0.75rem 1.25rem; min-width: 100px; }}
    .card strong {{ display: block; font-size: 1.4rem; }}
    table {{ width: 100%; border-collapse: collapse; margin-bottom: 2rem; background: #161b22; }}
    th, td {{ border: 1px solid #30363d; padding: 0.6rem; text-align: left; vertical-align: top; }}
    th {{ background: #21262d; }}
    .badge {{ padding: 0.2rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 700; }}
    .badge-critical {{ background: #da3633; color: #fff; }}
    .badge-high {{ background: #d29922; color: #000; }}
    .badge-medium {{ background: #bb8009; color: #fff; }}
    .badge-low {{ background: #1f6feb; color: #fff; }}
    .badge-info {{ background: #30363d; color: #e6edf3; }}
    details {{ background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 0.75rem 1rem; margin-bottom: 0.75rem; }}
    summary {{ cursor: pointer; font-weight: 600; color: #79c0ff; }}
    pre {{ overflow-x: auto; color: #c9d1d9; }}
  </style>
</head>
<body>
  <h1>ApexRecon Recon Report: {html.escape(self.target)}</h1>
  <div class="meta">
    Profile: <strong>{html.escape(self.profile)}</strong> |
    Started: {html.escape(self.started_at)} |
    Duration: {self.duration_seconds}s
  </div>
  <div class="cards">
    <div class="card"><span>Critical</span><strong>{counts['critical']}</strong></div>
    <div class="card"><span>High</span><strong>{counts['high']}</strong></div>
    <div class="card"><span>Medium</span><strong>{counts['medium']}</strong></div>
    <div class="card"><span>Low</span><strong>{counts['low']}</strong></div>
    <div class="card"><span>Info</span><strong>{counts['info']}</strong></div>
  </div>
  <h2>Findings</h2>
  <table>
    <thead><tr><th>Severity</th><th>Module</th><th>Title</th><th>Detail</th><th>Evidence</th></tr></thead>
    <tbody>{findings_html}</tbody>
  </table>
  <h2>Module Data</h2>
  {"".join(sections_html)}
</body>
</html>
"""

    def save(self, output_path: str, fmt: str = "json") -> Path:
        """Write report to `output_path` in the requested format (`json`, `md`, `html`, `txt`)."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        fmt_norm = fmt.lower().strip()
        if fmt_norm == "json":
            content = self.to_json()
        elif fmt_norm in {"md", "markdown"}:
            content = self.to_markdown()
        elif fmt_norm == "html":
            content = self.to_html()
        elif fmt_norm == "txt":
            content = self.to_markdown()
        else:
            raise ValueError(f"Unsupported report format: {fmt}")
        path.write_text(content, encoding="utf-8")
        return path
