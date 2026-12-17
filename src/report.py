"""Report generation for the Cloud Misconfiguration Detector.

Three output formats, all built from the same findings list:

* ``render_cli_report``    -- readable terminal output for the demo
* ``build_json_report``    -- machine-readable dict (written with --json)
* ``render_ticket_summary``-- plain-text, copy-paste-ready summary for a
                              ticket (Jira / ServiceNow style)
* ``render_html_report``   -- standalone HTML page (written with --html)
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any

from checks import Finding
from scoring import posture_grade, posture_score, risk_score, severity_counts

SEVERITY_ICON = {
    "Critical": "[CRITICAL]",
    "High": "[HIGH]    ",
    "Medium": "[MEDIUM]  ",
    "Low": "[LOW]     ",
}


def _summary_line(findings: list[Finding]) -> str:
    counts = severity_counts(findings)
    parts = [f"{counts[s]} {s}" for s in counts if counts[s]]
    return ", ".join(parts) if parts else "no findings"


def render_cli_report(
    findings: list[Finding],
    *,
    source_name: str,
    resource_count: int,
) -> str:
    """Human-readable terminal report."""
    score = posture_score(findings)
    lines: list[str] = []
    lines.append("=" * 72)
    lines.append("  CLOUD MISCONFIGURATION DETECTOR - Azure CSPM Scan")
    lines.append("=" * 72)
    lines.append(f"  Source            : {source_name}")
    lines.append(f"  Resources scanned : {resource_count}")
    lines.append(f"  Findings          : {len(findings)} ({_summary_line(findings)})")
    lines.append(f"  Posture score     : {score}/100 ({posture_grade(score)})")
    lines.append("=" * 72)

    if not findings:
        lines.append("")
        lines.append("  No misconfigurations found. Configuration looks clean.")
        lines.append("")
        return "\n".join(lines)

    for index, finding in enumerate(findings, start=1):
        lines.append("")
        lines.append(
            f"{index}. {SEVERITY_ICON.get(finding.severity, '')} "
            f"{finding.title}  (risk {risk_score(finding)}/100)"
        )
        lines.append(f"   Check      : {finding.check_id}")
        lines.append(f"   Resource   : {finding.resource}")
        lines.append(f"   Evidence   : {finding.evidence}")
        lines.append(f"   CIS        : {finding.cis_mapping}")
        lines.append(f"   NIST       : {finding.nist_mapping}")
        lines.append(f"   Remediation: {finding.remediation}")

    lines.append("")
    lines.append("-" * 72)
    lines.append(f"  Posture score: {score}/100 ({posture_grade(score)}) - "
                 f"{len(findings)} finding(s): {_summary_line(findings)}")
    lines.append("-" * 72)
    return "\n".join(lines)


def build_json_report(
    findings: list[Finding],
    *,
    source_name: str,
    resource_count: int,
) -> dict[str, Any]:
    """Machine-readable report structure."""
    score = posture_score(findings)
    return {
        "tool": "cloud-misconfiguration-detector",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": source_name,
        "resources_scanned": resource_count,
        "posture_score": score,
        "posture_grade": posture_grade(score),
        "finding_count": len(findings),
        "severity_counts": severity_counts(findings),
        "findings": [
            {**finding.to_dict(), "risk_score": risk_score(finding)}
            for finding in findings
        ],
    }


def render_ticket_summary(
    findings: list[Finding],
    *,
    source_name: str,
    resource_count: int,
) -> str:
    """Plain-text summary ready to paste into a ticket."""
    score = posture_score(findings)
    lines = [
        f"Azure CSPM scan of {source_name}: posture score {score}/100 "
        f"({posture_grade(score)}), {len(findings)} finding(s) across "
        f"{resource_count} resources ({_summary_line(findings)}).",
        "",
    ]
    if not findings:
        lines.append("No misconfigurations found. No action required.")
        return "\n".join(lines)

    lines.append("Findings (worst first):")
    for finding in findings:
        lines.append(
            f"- [{finding.severity}] {finding.title} - {finding.resource} "
            f"({finding.check_id}; {finding.nist_mapping.split('(')[0].strip()})"
        )
    lines.append("")
    lines.append("Recommended first actions:")
    seen: set[str] = set()
    for finding in findings:
        if finding.check_id in seen:
            continue
        seen.add(finding.check_id)
        lines.append(f"- {finding.check_id}: {finding.remediation}")
    return "\n".join(lines)


def render_html_report(
    findings: list[Finding],
    *,
    source_name: str,
    resource_count: int,
) -> str:
    """Standalone HTML report (no external assets)."""
    score = posture_score(findings)
    counts = severity_counts(findings)
    esc = html.escape

    rows = []
    for finding in findings:
        rows.append(
            "<tr>"
            f"<td><span class='sev sev-{esc(finding.severity.lower())}'>"
            f"{esc(finding.severity)}</span></td>"
            f"<td>{esc(finding.title)}<br><small>{esc(finding.check_id)}</small></td>"
            f"<td>{esc(finding.resource)}</td>"
            f"<td>{esc(finding.evidence)}</td>"
            f"<td>{esc(finding.cis_mapping)}<br>{esc(finding.nist_mapping)}</td>"
            f"<td>{esc(finding.remediation)}</td>"
            f"<td>{risk_score(finding)}</td>"
            "</tr>"
        )
    table_body = "\n".join(rows) or (
        "<tr><td colspan='7'>No misconfigurations found.</td></tr>"
    )
    ticket = esc(render_ticket_summary(
        findings, source_name=source_name, resource_count=resource_count))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Azure CSPM Scan - {esc(source_name)}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif;
         margin: 2rem auto; max-width: 1100px; padding: 0 1rem; color: #1a1a2e; }}
  h1 {{ font-size: 1.4rem; }}
  .score {{ font-size: 2.4rem; font-weight: 700; }}
  .cards {{ display: flex; gap: 1rem; flex-wrap: wrap; margin: 1rem 0; }}
  .card {{ border: 1px solid #ddd; border-radius: 8px; padding: 1rem 1.4rem; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 0.88rem; }}
  th, td {{ border: 1px solid #ddd; padding: 0.5rem; text-align: left;
            vertical-align: top; }}
  th {{ background: #f0f2f5; }}
  .sev {{ padding: 0.15rem 0.5rem; border-radius: 4px; color: #fff;
          font-weight: 600; font-size: 0.78rem; }}
  .sev-critical {{ background: #b00020; }} .sev-high {{ background: #e65100; }}
  .sev-medium {{ background: #f9a825; color: #222; }} .sev-low {{ background: #2e7d32; }}
  pre {{ background: #f6f8fa; padding: 1rem; border-radius: 8px;
         white-space: pre-wrap; }}
</style>
</head>
<body>
<h1>Cloud Misconfiguration Detector - Azure CSPM Scan</h1>
<p>Source: <strong>{esc(source_name)}</strong> |
   Resources scanned: {resource_count} |
   Findings: {len(findings)} ({esc(_summary_line(findings))})</p>
<div class="cards">
  <div class="card"><div class="score">{score}/100</div>
    Posture score ({esc(posture_grade(score))})</div>
  <div class="card"><div class="score">{counts['Critical']}</div>Critical</div>
  <div class="card"><div class="score">{counts['High']}</div>High</div>
  <div class="card"><div class="score">{counts['Medium']}</div>Medium</div>
  <div class="card"><div class="score">{counts['Low']}</div>Low</div>
</div>
<table>
<tr><th>Severity</th><th>Finding</th><th>Resource</th><th>Evidence</th>
<th>Mapping</th><th>Remediation</th><th>Risk</th></tr>
{table_body}
</table>
<h2>Ticket-ready summary</h2>
<pre>{ticket}</pre>
</body>
</html>
"""


def write_json_report(report: dict[str, Any], path: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
