"""Command-line interface for creating false-positive reports."""

from __future__ import annotations

import argparse
from pathlib import Path

from .false_positive import create_report, open_issue, write_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Create a privacy-preserving false-positive report."
    )
    parser.add_argument("--detection", required=True, help="Detection name or rule")
    parser.add_argument("--hash", dest="sha256", help="SHA-256 of the file")
    parser.add_argument("--path", help="Local quarantined file; used to hash it")
    parser.add_argument("--context", default="", help="How the file is known to be safe")
    parser.add_argument("--version", default="0.1.0", dest="app_version")
    parser.add_argument(
        "--output",
        default="false-positive-report.json",
        help="Local JSON report path",
    )
    parser.add_argument(
        "--no-open",
        action="store_true",
        help="Save the report without opening a GitHub Issue",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = create_report(
            detection=args.detection,
            sha256=args.sha256,
            path=args.path,
            context=args.context,
            app_version=args.app_version,
        )
        output = write_report(report, args.output)
        print(f"Report saved to: {output.resolve()}")
        if not args.no_open:
            if not open_issue(report):
                print("Could not open your browser. Review the local report before submitting.")
                return 2
            print("Opened GitHub Issue for your review. Nothing was submitted automatically.")
        return 0
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=__import__("sys").stderr)
        return 1
