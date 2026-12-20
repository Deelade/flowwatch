"""Command line interface for flowwatch."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .engine import analyze_path
from .formats import FORMATS, format_rules_text, render
from .models import FlowError, SEVERITIES, SEVERITY_RANK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="flowwatch",
        description="Analyzer for Zeek conn.log flow logs: traffic summary and 12 detection rules.",
    )
    parser.add_argument(
        "--version", action="version", version=f"flowwatch {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser("analyze", help="analyze one Zeek conn.log file")
    analyze.add_argument("path", help="path to a conn.log TSV file")
    analyze.add_argument(
        "--format",
        choices=FORMATS,
        default="text",
        help="report format (default: text)",
    )
    analyze.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    analyze.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="write the report to FILE instead of stdout",
    )

    subparsers.add_parser("rules", help="list all detection rules")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        sys.stdout.write(format_rules_text())
        return 0

    if args.command == "analyze":
        try:
            result = analyze_path(args.path)
        except FlowError as exc:
            print(f"flowwatch: error: {exc}", file=sys.stderr)
            return 2

        report = render(result, args.format)
        if args.output:
            try:
                Path(args.output).write_text(report, encoding="utf-8")
            except OSError as exc:
                print(
                    f"flowwatch: error: cannot write {args.output}: "
                    f"{exc.strerror or exc}",
                    file=sys.stderr,
                )
                return 2
        else:
            sys.stdout.write(report)

        threshold = SEVERITY_RANK[args.min_severity]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in result.findings):
            return 1
        return 0

    parser.error(f"unknown command: {args.command}")  # pragma: no cover
    return 2
