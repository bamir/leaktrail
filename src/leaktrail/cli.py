"""Command line entry point."""

import argparse
import os
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from leaktrail import __version__, baseline, staged
from leaktrail.detectors.rules import SEVERITIES
from leaktrail.history import DEFAULT_MAX_BYTES, HistoryError, top_folder
from leaktrail.reports import html, json, terminal
from leaktrail.scanner import ScanResult, scan

_MEGABYTE = 1024 * 1024
_MAX_PROCESSES = 8
_PATH_HELP = "repository folder (default: this folder)"
_REPORTS = {"text": terminal, "json": json, "html": html}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="leaktrail",
        description="Find secrets, malicious code and security weaknesses buried in git history.",
        epilog="Not released yet: it can miss secrets, so do not make it your only protection.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    commands = parser.add_subparsers(dest="command", metavar="command")
    scan_parser = commands.add_parser(
        "scan",
        help="search the history for secrets and malicious code, and the current code for "
        "weaknesses",
        description="Search every branch and tag of a git repository for secrets, and for "
        "known patterns of malicious code. Secrets are masked in the output. The code in the last commit is also "
        "checked for risky patterns, in PHP, Python, JavaScript, TypeScript, Java, "
        "C# and Go.",
        epilog="Everything runs on this computer, except --check-dependencies. "
        "Exit codes: 0 when the scan finished, 1 when it found something that "
        "--fail-on asks for, and 2 when it could not finish.",
    )
    scan_parser.add_argument(
        "path", nargs="?", default=".", help=_PATH_HELP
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
    scan_parser.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        metavar="SEVERITY",
        help="exit with code 1 if there is a finding of this severity or a higher "
        f"one: {', '.join(SEVERITIES)}. For automatic checks",
    )
    known = scan_parser.add_mutually_exclusive_group()
    known.add_argument(
        "--baseline",
        type=Path,
        metavar="FILE",
        help="leave out the findings listed in this file",
    )
    known.add_argument(
        "--write-baseline",
        type=Path,
        metavar="FILE",
        help="save all findings of this scan in a file for --baseline",
    )

    staged_parser = commands.add_parser(
        "staged",
        help="search the files you are about to commit for new secrets",
        description="Search the staged files of a git repository for secrets that "
        "are not in the last commit.",
        epilog="Exit codes: 0 when there are none, 1 when there are, and 2 when the "
        "check could not finish.",
    )
    staged_parser.add_argument("path", nargs="?", default=".", help=_PATH_HELP)
    hook_parser = commands.add_parser(
        "install-hook",
        help="check for secrets before every commit",
        description="Make git run 'leaktrail staged' before every commit in this "
        "copy of the repository. An existing hook is never replaced.",
    )
    hook_parser.add_argument("path", nargs="?", default=".", help=_PATH_HELP)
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
    if arguments.command == "scan":
        return _scan(parser, arguments)
    try:
        if arguments.command == "staged":
            result = staged.check(arguments.path)
            print(terminal.render_staged(result))
            return 1 if result.findings else 0
        hook = staged.install_hook(arguments.path)
    except (HistoryError, OSError) as error:
        print(f"leaktrail: {terminal.escape(str(error))}", file=sys.stderr)
        return 2
    print(
        f"Installed {terminal.escape(str(hook))}\n"
        "Every commit in this copy of the repository is now checked for new secrets."
    )
    return 0


def _scan(parser: argparse.ArgumentParser, arguments: argparse.Namespace) -> int:
    output = arguments.output
    if output is None and arguments.format == "html" and sys.stdout.isatty():
        parser.error("add --output FILE to save the HTML report")
    if output is not None and (problem := _output_problem(output, Path(arguments.path))):
        parser.error(f"cannot save the report: {terminal.escape(problem)}")
    saved = arguments.write_baseline
    if saved is not None:
        if arguments.fail_on:
            parser.error("--write-baseline accepts every finding, so --fail-on has no use")
        if problem := _output_problem(saved, Path(arguments.path)):
            parser.error(f"cannot save the baseline: {terminal.escape(problem)}")
    known = None
    if arguments.baseline is not None:
        try:
            known = arguments.baseline.read_text("utf-8-sig")
        except (OSError, ValueError) as error:
            reason = getattr(error, "strerror", None) or "it is not a text file"
            print(f"leaktrail: cannot read the baseline: {reason}", file=sys.stderr)
            return 2
    try:
        result = scan(
            arguments.path,
            max(1, int(arguments.max_file_size * _MEGABYTE)),
            check_dependencies=arguments.check_dependencies,
            # One is left for git and for the rest of the computer.
            processes=min(_MAX_PROCESSES, max(1, (os.cpu_count() or 1) - 1)),
        )
    except HistoryError as error:
        print(f"leaktrail: {terminal.escape(str(error))}", file=sys.stderr)
        return 2
    if saved is not None:
        try:
            _save(saved, baseline.render(result))
        except OSError as error:
            reason = terminal.escape(error.strerror or "unknown error")
            print(f"leaktrail: cannot save the baseline: {reason}", file=sys.stderr)
            return 2
        # Not mixed with a report that another program reads.
        print(f"Baseline saved to {terminal.escape(str(saved))}", file=sys.stderr)
    if known is not None:
        try:
            baseline.hide_known(result, known)
        except baseline.BaselineError as error:
            print(f"leaktrail: cannot use the baseline: {error}", file=sys.stderr)
            return 2
    code = 1 if _is_failure(result, arguments.fail_on) else 0
    report = _REPORTS[arguments.format].render(result)
    if output is None:
        print(report)
        return code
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
    suspects = len(result.malicious_findings)
    print(
        f"Found {len(result.findings)} possible secrets"
        f"{',' if dependencies else ' and'} "
        f"{len(result.code_findings)} places with risky code or settings{dependencies}. "
        + (f"Found {suspects} signs of malicious code. " if suspects else "") +
        f"Report saved to {terminal.escape(str(output))}"
    )
    return code


def _is_failure(result: ScanResult, fail_on: str | None) -> bool:
    if fail_on is None:
        return False
    serious = SEVERITIES[: SEVERITIES.index(fail_on) + 1]
    return any(
        finding.severity in serious
        for finding in (
            *result.findings, *result.malicious_findings, *result.code_findings,
            *result.dependency_findings,
        )
    )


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
