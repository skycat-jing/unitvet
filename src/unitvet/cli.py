"""Command line entry point for unitvet."""

from __future__ import annotations

import argparse
import glob
import os
import sys
from typing import List

from .checks import CHECK_IDS, count_by_severity, run_checks, score, sort_findings
from .report import render_json, render_text
from .unit import merge, parse_unit

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="unitvet",
        description=(
            "Review a systemd service unit for privilege, sandboxing, filesystem "
            "and restart-policy problems, and print a hardening score."
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        help="unit file, or a directory of *.service files",
    )
    parser.add_argument(
        "--drop-in",
        action="append",
        default=[],
        metavar="FILE",
        help="drop-in override to apply on top of the unit (repeatable)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=None,
        help="also fail when the hardening score is below this number",
    )
    parser.add_argument(
        "--list-checks",
        action="store_true",
        help="print every check id and exit",
    )
    return parser


def read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def collect_units(path: str) -> List[str]:
    if os.path.isdir(path):
        found = sorted(glob.glob(os.path.join(path, "*.service")))
        return found
    return [path]


def review(path: str, dropins: List[str], fmt: str, fail_on: str, min_score):
    unit = parse_unit(path, read_text(path))
    if dropins:
        overrides = [parse_unit(p, read_text(p)) for p in dropins]
        unit = merge(unit, overrides)

    findings = sort_findings(run_checks(unit))
    total, credits = score(unit)

    if fmt == "json":
        print(render_json(findings, unit, total, credits))
    else:
        print(render_text(findings, unit, total, credits))

    if fail_on != "never":
        threshold = SEVERITY_RANK[fail_on]
        for finding in findings:
            if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
                return 1
    if min_score is not None and total < min_score:
        return 1
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_checks:
        for check in CHECK_IDS:
            print(check)
        return 0

    if not args.path:
        parser.error("a unit file or directory is required")

    paths = collect_units(args.path)
    if not paths:
        print(f"unitvet: no .service files under {args.path}", file=sys.stderr)
        return 2

    status = 0
    for index, path in enumerate(paths):
        if not os.path.exists(path):
            print(f"unitvet: cannot read {path}", file=sys.stderr)
            status = 2
            continue
        if index:
            print()
        code = review(path, args.drop_in, args.format, args.fail_on, args.min_score)
        if code and not status:
            status = code
    return status


if __name__ == "__main__":
    raise SystemExit(main())
