"""Command line entry point."""

import argparse
import os
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from leaktrail import __version__
from leaktrail.history import DEFAULT_MAX_BYTES, HistoryError, top_folder
from leaktrail.reports import html, json, terminal
from leaktrail.scanner import scan

_MEGABYTE = 1024 * 1024
_REPORTS = {"text": terminal, "json": json, "html": html}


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
        help="search the history for secrets, and the current code for weaknesses",
        description="Search every branch and tag of a git repository for secrets. "
        "Secrets are masked in the output. The code in the last commit is also "
        "checked for risky patterns, in PHP, Python, JavaScript, TypeScript, Java, "
        "C# and Go.",
        epilog="Everything runs on this computer, except --check-dependencies. "
        "Exit codes: 0 when the scan finished, with or without findings, "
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
        choices=tuple(_REPORTS),
        default="text",
        help="how to show the results (default: %(default)s)",
    )
    scan_parser.add_argument(
        "--output",
        type=Path,
        metavar="FILE",
        help="save the report in this file, replacing it if it exists",
    )
    scan_parser.add_argument(
        "--check-dependencies",
        action="store_true",
        help="also look up dependencies in the last commit in the OSV database. "
        "This sends their names and versions to osv.dev over the internet",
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
    output = arguments.output
    if output is None and arguments.format == "html" and sys.stdout.isatty():
        parser.error("add --output FILE to save the HTML report")
    if output is not None and (problem := _output_problem(output, Path(arguments.path))):
        parser.error(f"cannot save the report: {terminal.escape(problem)}")
    try:
        result = scan(
            arguments.path,
            max(1, int(arguments.max_file_size * _MEGABYTE)),
            check_dependencies=arguments.check_dependencies,
        )
    except HistoryError as error:
        print(f"leaktrail: {terminal.escape(str(error))}", file=sys.stderr)
        return 2
    report = _REPORTS[arguments.format].render(result)
    if output is None:
        print(report)
        return 0
    try:
        _save(output, report)
    except OSError as error:
        reason = terminal.escape(error.strerror or "unknown error")
        print(f"leaktrail: cannot save the report: {reason}", file=sys.stderr)
        return 2
    dependencies = (
        "" if result.dependencies is None
        else f" and {len(result.dependency_findings)} dependencies with known weaknesses"
    )
    print(
        f"Found {len(result.findings)} possible secrets"
        f"{',' if dependencies else ' and'} "
        f"{len(result.code_findings)} places with risky code{dependencies}. "
        f"Report saved to {terminal.escape(str(output))}"
    )
    return 0


def _output_problem(path: Path, scanned: Path) -> str | None:
    """Find mistakes before the scan, which can take a while."""
    if not path.parent.is_dir():
        return f"no such folder: {path.parent}"
    # A link in a hostile repository could point at any of the user's files.
    if path.is_symlink() or (path.exists() and not path.is_file()):
        return f"not an ordinary file: {path}"
    # The same goes for a linked folder. Links outside the repository are the
    # user's own, and common: /tmp is one on macOS.
    repository = top_folder(scanned)
    for folder in (Path.cwd() / path).parents:
        if _is_link(folder) and folder.parent.resolve().is_relative_to(repository):
            return f"the scanned repository contains a linked folder: {folder}"
    return None


def _is_link(folder: Path) -> bool:
    # Windows has a second kind of link. Python 3.11 cannot recognize it, but
    # git never creates one either.
    is_junction = getattr(folder, "is_junction", lambda: False)
    return folder.is_symlink() or is_junction()


def _save(path: Path, report: str) -> None:
    """Write a complete report or nothing, readable only by the user."""
    handle, temporary = tempfile.mkstemp(prefix=".leaktrail-", dir=path.parent)
    try:
        with open(handle, "w", encoding="utf-8", errors="backslashreplace",
                  newline="\n") as file:
            file.write(report.rstrip("\n") + "\n")
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise


def _positive_number(text: str) -> float:
    number = float(text)
    if not 0 < number < 1_000_000:
        raise argparse.ArgumentTypeError("must be above zero")
    return number


if __name__ == "__main__":
    raise SystemExit(main())
