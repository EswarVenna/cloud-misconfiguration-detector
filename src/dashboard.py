#!/usr/bin/env python3
"""Web dashboard for the Cloud Misconfiguration Detector.

A deliberately small, dependency-free web UI built on ``http.server``:

    python3 src/dashboard.py            # http://localhost:8000
    python3 src/dashboard.py --port 8080

Flow: upload an Azure configuration JSON (or click "Scan sample data"),
then see the posture score, severity counts, a findings table with
CIS/NIST mappings, and a ticket-ready remediation summary.

No integrations, no external assets, no JavaScript frameworks -- the
same checks engine as the CLI does all the work server-side.
"""

from __future__ import annotations

import argparse
import html
import re
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from collector import ConfigError, count_resources, load_config, load_config_from_text  # noqa: E402
from checks import CHECK_CATALOG, run_all_checks  # noqa: E402
from report import render_ticket_summary  # noqa: E402
from scoring import posture_grade, posture_score, risk_score, severity_counts  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_PATH = PROJECT_ROOT / "sample_data" / "azure_sample.json"

PAGE_STYLE = """
  body { font-family: -apple-system, Segoe UI, Roboto, sans-serif;
         margin: 2rem auto; max-width: 1100px; padding: 0 1rem; color: #1a1a2e; }
  h1 { font-size: 1.4rem; } .sub { color: #555; }
  .score { font-size: 2.4rem; font-weight: 700; }
  .cards { display: flex; gap: 1rem; flex-wrap: wrap; margin: 1rem 0; }
  .card { border: 1px solid #ddd; border-radius: 8px; padding: 1rem 1.4rem; }
  table { border-collapse: collapse; width: 100%; font-size: 0.88rem; margin: 1rem 0; }
  th, td { border: 1px solid #ddd; padding: 0.5rem; text-align: left; vertical-align: top; }
  th { background: #f0f2f5; }
  .sev { padding: 0.15rem 0.5rem; border-radius: 4px; color: #fff;
         font-weight: 600; font-size: 0.78rem; }
  .sev-critical { background: #b00020; } .sev-high { background: #e65100; }
  .sev-medium { background: #f9a825; color: #222; } .sev-low { background: #2e7d32; }
  pre { background: #f6f8fa; padding: 1rem; border-radius: 8px; white-space: pre-wrap; }
  button { background: #1565c0; color: #fff; border: 0; border-radius: 6px;
           padding: 0.6rem 1.2rem; font-size: 0.95rem; cursor: pointer; }
  button.secondary { background: #455a64; }
  .error { background: #fdecea; border: 1px solid #b00020; border-radius: 8px;
           padding: 1rem; }
"""


def _page(title: str, body: str) -> bytes:
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>{html.escape(title)}</title>
<style>{PAGE_STYLE}</style></head>
<body>{body}</body>
</html>""".encode("utf-8")


def render_home(error: str | None = None) -> bytes:
    esc = html.escape
    error_block = f'<div class="error">{esc(error)}</div>' if error else ""
    catalog_rows = "\n".join(
        f"<tr><td>{esc(check_id)}</td><td>{esc(title)}</td>"
        f"<td><span class='sev sev-{esc(severity.lower())}'>{esc(severity)}</span></td></tr>"
        for check_id, title, severity in CHECK_CATALOG
    )
    body = f"""
<h1>Cloud Misconfiguration Detector</h1>
<p class="sub">Azure CSPM-lite: scan a configuration export for common
misconfigurations, mapped to CIS Azure Benchmark and NIST 800-53 controls.</p>
{error_block}
<form method="post" action="/scan" enctype="multipart/form-data">
  <p><label>Azure configuration JSON:
     <input type="file" name="config_file" accept=".json,application/json"></label></p>
  <p>
    <button type="submit" name="action" value="upload">Scan uploaded file</button>
    <button type="submit" name="action" value="sample" class="secondary">
      Scan sample data</button>
  </p>
</form>
<h2>Checks performed</h2>
<table><tr><th>Check ID</th><th>Check</th><th>Severity</th></tr>
{catalog_rows}
</table>
"""
    return _page("Cloud Misconfiguration Detector", body)


def render_results(findings, *, source_name: str, resource_count: int) -> bytes:
    esc = html.escape
    score = posture_score(findings)
    counts = severity_counts(findings)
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
        "<tr><td colspan='7'>No misconfigurations found. "
        "Configuration looks clean.</td></tr>"
    )
    ticket = esc(render_ticket_summary(
        findings, source_name=source_name, resource_count=resource_count))
    body = f"""
<h1>Scan results</h1>
<p>Source: <strong>{esc(source_name)}</strong> |
   Resources scanned: {resource_count} |
   Findings: {len(findings)}</p>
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
<h2>Remediation summary (ticket-ready)</h2>
<pre>{ticket}</pre>
<p><a href="/">Scan another configuration</a></p>
"""
    return _page("Scan results - Cloud Misconfiguration Detector", body)


def parse_multipart(body: bytes, content_type: str) -> dict[str, bytes]:
    """Minimal multipart/form-data parser (single file + text fields).

    The stdlib ``cgi`` module was removed in Python 3.13, so the few
    lines needed for this form are implemented directly.
    """
    match = re.search(r"boundary=([^;]+)", content_type)
    if not match:
        return {}
    boundary = match.group(1).strip().strip('"').encode()
    fields: dict[str, bytes] = {}
    for part in body.split(b"--" + boundary):
        if b"\r\n\r\n" not in part:
            continue
        header, data = part.split(b"\r\n\r\n", 1)
        # Strip the CRLF that precedes the next boundary.
        if data.endswith(b"\r\n"):
            data = data[:-2]
        name_match = re.search(rb'name="([^"]+)"', header)
        if name_match:
            fields[name_match.group(1).decode()] = data
    return fields


class DashboardHandler(BaseHTTPRequestHandler):
    """Routes: GET / (upload form), POST /scan (results)."""

    def do_GET(self) -> None:  # noqa: N802 (http.server API)
        if self.path in ("/", "/index.html"):
            self._send(render_home())
        else:
            self._send(_page("Not found", "<h1>404 - Not found</h1>"), status=404)

    def do_POST(self) -> None:  # noqa: N802 (http.server API)
        if self.path != "/scan":
            self._send(_page("Not found", "<h1>404 - Not found</h1>"), status=404)
            return
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else b""
        fields = parse_multipart(body, self.headers.get("Content-Type", ""))
        action = fields.get("action", b"").decode(errors="ignore")

        try:
            if action == "sample":
                config = load_config(SAMPLE_PATH)
                source_name = SAMPLE_PATH.name
            else:
                uploaded = fields.get("config_file", b"")
                if not uploaded.strip():
                    self._send(render_home(
                        "No file was uploaded. Choose a JSON file, or use "
                        "'Scan sample data'."))
                    return
                config = load_config_from_text(uploaded.decode("utf-8"))
                source_name = "uploaded configuration"
        except (ConfigError, UnicodeDecodeError) as exc:
            self._send(render_home(str(exc)))
            return

        findings = run_all_checks(config)
        self._send(render_results(
            findings,
            source_name=source_name,
            resource_count=count_resources(config),
        ))

    def _send(self, payload: bytes, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        # Keep the demo terminal clean; uncomment for request logging.
        pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CSPM dashboard (stdlib only).")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args(argv)

    server = HTTPServer((args.host, args.port), DashboardHandler)
    print(f"Dashboard running at http://{args.host}:{args.port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
