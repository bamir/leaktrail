"""Compare LeakTrail with other scanners. Prints counts only, never a finding.

    python benchmark/compare.py scan REPOSITORY RESULTS_FOLDER --tool leaktrail= --tool NAME=PROGRAM ...
    python benchmark/compare.py labels CREDDATA_FOLDER RESULTS_FOLDER

"scan" runs the named scanners (leaktrail, gitleaks, betterleaks) with their
default settings, and saves where each one found something. The secrets are left
out of those files. "labels" compares saved results with the labels of CredData.
With --half, it uses only half of the projects: 0 is the half that was looked at
while improving LeakTrail, and 1 is the half that was only measured.
"""

import argparse
import csv
import json
import os
import subprocess
import sys
import tempfile
import time
import zlib
from collections import Counter, defaultdict
from pathlib import Path

# A place is (path, first line, last line).
Place = tuple[str, int, int]


def leaktrail(repository: Path, _: str, report: Path) -> set[Place]:
    subprocess.run(
        [sys.executable, "-P", "-m", "leaktrail.cli", "scan", str(repository),
         "--format", "json", "--output", str(report)], check=True, capture_output=True)
    findings = json.loads(report.read_text("utf-8"))["findings"]
    return {(place["path"], place["line"], place["line"])
            for finding in findings for place in finding["locations"]
            if place["kind"] == "file"}


def gitleaks(repository: Path, program: str, report: Path) -> set[Place]:
    # Its settings and ignore files in the repository are not used.
    config = report.with_suffix(".toml")
    config.write_text("[extend]\nuseDefault = true\n", "utf-8")
    subprocess.run(
        [program, "git", "--no-banner", "--redact", "--exit-code", "0", "-c", str(config),
         "-i", str(report.parent), "-f", "json", "-r", str(report), str(repository)],
        check=True, capture_output=True)
    return {(f["File"], f["StartLine"], f["EndLine"])
            for f in json.loads(report.read_text("utf-8"))}


def betterleaks(repository: Path, program: str, report: Path) -> set[Place]:
    # Without --validate, which would try the found keys at their providers.
    environment = {k: v for k, v in os.environ.items() if not k.startswith("BETTERLEAKS_")}
    subprocess.run(
        [program, "git", "--no-banner", "--silent", "--redact", "--exit-code", "0",
         "-o", str(report), str(repository)],
        check=True, capture_output=True, env=environment)
    return {(f["location"]["path"], f["location"]["start_line"], f["location"]["end_line"])
            for f in json.loads(report.read_text("utf-8"))["findings"]}


TOOLS = {"leaktrail": leaktrail, "gitleaks": gitleaks, "betterleaks": betterleaks}


def scan(repository: Path, results: Path, programs: dict[str, str]) -> None:
    results.mkdir(parents=True, exist_ok=True)
    for name, program in programs.items():
        with tempfile.TemporaryDirectory() as folder:
            start = time.perf_counter()
            places = TOOLS[name](repository, program, Path(folder) / "report.json")
            seconds = time.perf_counter() - start
        (results / f"{name}.json").write_text(json.dumps(sorted(places)), "utf-8")
        print(f"{name}: {len(places)} places in {len({p[0] for p in places})} files, "
              f"{seconds:.0f} s", flush=True)


def load_labels(creddata: Path, files: set[str], half: int | None) -> list[dict]:
    labels = []
    for path in sorted((creddata / "meta").glob("*.csv")):
        if half is not None and zlib.crc32(path.stem.encode()) % 2 != half:
            continue
        with open(path, encoding="utf-8", newline="") as file:
            labels += [row for row in csv.DictReader(file) if row["FilePath"] in files]
    return labels


def compare(creddata: Path, results: Path, half: int | None) -> None:
    files = set((results / "files.txt").read_text("utf-8").split("\n"))
    # Several labels can describe one place. A place with a real secret counts as real.
    truth: dict[Place, set[str]] = defaultdict(set)
    marks: dict[Place, set[str]] = defaultdict(set)
    for row in load_labels(creddata, files, half):
        place = row["FilePath"], int(row["LineStart"]), int(row["LineEnd"])
        marks[place].add(row["GroundTruth"])
        if row["GroundTruth"] == "T":
            truth[place].update(row["Category"].split(":"))
    lines = defaultdict(dict)  # path -> line -> "T", "X" or "F"
    for (path, first, last), values in marks.items():
        mark = "T" if "T" in values else "X" if "X" in values else "F"
        for line in range(first, last + 1):
            if "FXT".index(mark) >= "FXT".index(lines[path].get(line, "F")):
                lines[path][line] = mark
    hits = {}
    print(f"{len(truth)} places with a real secret, in {len(lines)} files with labels")
    for name in TOOLS:
        if not (results / f"{name}.json").exists():
            continue
        found = [tuple(p) for p in json.loads((results / f"{name}.json").read_text("utf-8"))]
        covered = defaultdict(set)
        kinds = Counter()
        # Files without labels here belong to the other half, or have no labels.
        found = [place for place in found if half is None or place[0] in lines]
        for path, first, last in found:
            here = {lines[path].get(line) for line in range(first, last + 1)}
            kinds[next((m for m in "TXF" if m in here), "none")] += 1
            covered[path].update(range(first, last + 1))
        hits[name] = {p for p in truth if covered[p[0]] & set(range(p[1], p[2] + 1))}
        right, wrong = kinds["T"], kinds["F"]
        print(f"{name}: found {len(hits[name])} ({len(hits[name]) / len(truth):.0%}), "
              f"reported {len(found)}: {right} real, {wrong} marked harmless, "
              f"{kinds['X']} unclear, {kinds['none']} without a label")
    totals = Counter(kind for kinds in truth.values() for kind in kinds)
    print("\nFound by category:", ", ".join(hits))
    for kind, total in totals.most_common():
        counts = [sum(kind in truth[p] for p in found) for found in hits.values()]
        print(f"{kind}: {total}:", *counts)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    scanning = commands.add_parser("scan")
    scanning.add_argument("repository", type=Path)
    scanning.add_argument("results", type=Path)
    scanning.add_argument("--tool", action="append", default=[], metavar="NAME=PROGRAM")
    labels = commands.add_parser("labels")
    labels.add_argument("creddata", type=Path)
    labels.add_argument("results", type=Path)
    labels.add_argument("--half", type=int, choices=(0, 1))
    arguments = parser.parse_args()
    if arguments.command == "scan":
        programs = dict(tool.split("=", 1) for tool in arguments.tool)
        scan(arguments.repository, arguments.results, programs)
    else:
        compare(arguments.creddata, arguments.results, arguments.half)


if __name__ == "__main__":
    main()
