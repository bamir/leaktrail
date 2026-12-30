"""Command line entry point."""

import argparse
from collections.abc import Sequence

from leaktrail import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="leaktrail",
        description="Find secrets and security weaknesses buried in git history.",
        epilog="Early development: scanning is not available yet.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    parser.parse_args(argv)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
