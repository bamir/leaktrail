"""Command line entry point."""

import argparse
import sys
from collections.abc import Sequence

from leaktrail import __version__
from leaktrail.history import DEFAULT_MAX_BYTES, HistoryError
from leaktrail.reports import json, terminal
from leaktrail.scanner import scan

_MEGABYTE = 1024 * 1024


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="leaktrail",
        description="Find secrets and security weaknesses buried in git history.",
        epilog="Early development: do not rely on it to protect a real project.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    commands = parser.add_subparsers(dest="command", metavar="command")
    scan_parser = commands.add_parser(
        "scan",
        help="search every branch and tag for secrets",
        description="Search every branch and tag of a git repository for secrets. "
        "Secrets are masked in the output.",
        epilog="Exit codes: 0 when the scan finished, with or without findings, "
        "and 2 when it could not.",
    )
    scan_parser.add_argument(
        "path", nargs="?", default=".", help="repository folder (default: this folder)"
    )
    scan_parser.add_argument(
        "--max-file-size",
        type=_positive_number,
        default=DEFAULT_MAX_BYTES / _MEGABYTE,
        metavar="MB",
        help="skip files larger than this (default: %(default)g)",
    )
    scan_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="how to show the results (default: %(default)s)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    arguments = parser.parse_args(argv)
    if arguments.command is None:
        parser.print_help()
        return 0

    for stream in (sys.stdout, sys.stderr):
        # Windows terminals cannot show every character a file name may contain.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    try:
        result = scan(arguments.path, max(1, int(arguments.max_file_size * _MEGABYTE)))
    except HistoryError as error:
        print(f"leaktrail: {terminal.escape(str(error))}", file=sys.stderr)
        return 2
    report = json if arguments.format == "json" else terminal
    print(report.render(result))
    return 0


def _positive_number(text: str) -> float:
    number = float(text)
    if not 0 < number < 1_000_000:
        raise argparse.ArgumentTypeError("must be above zero")
    return number


if __name__ == "__main__":
    raise SystemExit(main())
