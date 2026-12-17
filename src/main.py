#!/usr/bin/env python3
"""CLI entry point for the Cloud Misconfiguration Detector.

Usage:
    python3 src/main.py sample_data/azure_sample.json
    python3 src/main.py sample_data/azure_sample.json --json reports/scan.json
    python3 src/main.py sample_data/azure_sample.json --html reports/scan.html
    python3 src/main.py sample_data/azure_clean.json --ticket

Exit code is 0 when the scan runs (even if findings exist -- findings are
the product, not an error), and 2 for usage / file problems. Pass
``--fail-on-findings`` in CI to get exit code 1 when findings are present.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow running as `python3 src/main.py ...` from the project root:
# sibling modules (collector, checks, ...) live next to this file.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from collector import ConfigError, count_resources, load_config  # noqa: E402
from checks import run_all_checks  # noqa: E402
from report import (  # noqa: E402
    build_json_report,
    render_cli_report,
    render_html_report,
    render_ticket_summary,
    write_json_report,
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan an Azure configuration export for common "
                    "misconfigurations (CSPM-lite).",
    )
    parser.add_argument(
        "config",
        help="Path to the Azure configuration JSON file to scan.",
    )
    parser.add_argument(
        "--json",
        metavar="PATH",
        nargs="?",
        const="reports/scan.json",
        help="Also write a JSON report (default path: reports/scan.json).",
    )
    parser.add_argument(
        "--html",
        metavar="PATH",
        nargs="?",
        const="reports/scan.html",
        help="Also write an HTML report (default path: reports/scan.html).",
    )
    parser.add_argument(
        "--ticket",
        action="store_true",
        help="Print the ticket-ready summary after the CLI report.",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with code 1 if any findings are present (for CI gates).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    findings = run_all_checks(config)
    resource_count = count_resources(config)
    source_name = Path(args.config).name

    print(render_cli_report(
        findings, source_name=source_name, resource_count=resource_count))

    if args.ticket:
        print("\n--- Ticket-ready summary ---\n")
        print(render_ticket_summary(
            findings, source_name=source_name, resource_count=resource_count))

    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        write_json_report(
            build_json_report(findings, source_name=source_name,
                              resource_count=resource_count),
            args.json,
        )
        print(f"\nJSON report written to {args.json}")

    if args.html:
        Path(args.html).parent.mkdir(parents=True, exist_ok=True)
        Path(args.html).write_text(
            render_html_report(findings, source_name=source_name,
                               resource_count=resource_count),
            encoding="utf-8",
        )
        print(f"HTML report written to {args.html}")

    if args.fail_on_findings and findings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
