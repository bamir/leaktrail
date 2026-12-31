"""Check what is about to be committed, and install the hook that does so."""

import os
import shlex
import sys
from dataclasses import dataclass, field
from pathlib import Path

from leaktrail.detectors import Detector
from leaktrail.detectors.places import is_test_or_docs
from leaktrail.detectors.rules import SEVERITIES
from leaktrail.findings import mask
from leaktrail.history import DEFAULT_MAX_BYTES, HistoryError, Repository


@dataclass(frozen=True)
class StagedSecret:
    """A secret in a staged file. Never holds the raw value."""

    rule_id: str
    name: str
    severity: str
    confidence: str
    masked: str
    path: str
    line: int


@dataclass
class StagedResult:
    findings: list[StagedSecret] = field(default_factory=list)
    files: int = 0
    skipped: list[str] = field(default_factory=list)  # too large


def check(path: str | os.PathLike[str], max_bytes: int = DEFAULT_MAX_BYTES) -> StagedResult:
    """Find secrets in the staged files that the last commit does not have there."""
    detector = Detector()
    result = StagedResult()
    # Raw values stay in memory, and only while this function runs.
    known: set[str] = set()
    found = []
    for change in Repository(path).staged(max_bytes):
        # The old contents of every changed file count, so moving a file or
        # part of it does not make its secrets new.
        if change.old is not None:
            known.update(match.secret for match in detector.find(change.old, change.path))
        if change.is_large:
            result.skipped.append(detector.redact(change.path))
        if change.new is None:
            continue
        result.files += 1
        line, position = 1, 0
        for match in detector.find(change.new, change.path):
            line += change.new.count("\n", position, match.start)
            position = match.start
            found.append((match, change.path, line))
    result.findings = [
        StagedSecret(
            rule_id=match.rule.id,
            name=match.rule.name,
            severity=match.rule.severity_for(is_test_or_docs(file)),
            confidence=match.rule.confidence,
            masked=mask(match.secret, match.rule),
            path=detector.redact(file),
            line=line,
        )
        for match, file, line in found if match.secret not in known
    ]
    result.findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.path, f.line))
    return result


def install_hook(path: str | os.PathLike[str]) -> Path:
    """Make git run the check before every commit. Never replaces a hook."""
    repository = Repository(path)
    folder = repository.hooks_folder()
    if folder is None:
        raise HistoryError(
            "git is set to use hooks from a folder outside this repository, or in its "
            f"files. Add this line to the pre-commit hook there: {_command()}"
        )
    target = folder / "pre-commit"
    if target.exists() or target.is_symlink():
        raise HistoryError(
            f"there is already a hook in {target}. Add this line to it: {_command()}"
        )
    folder.mkdir(exist_ok=True)
    # "x" fails if the file appeared in the meantime.
    with open(target, "x", encoding="utf-8", newline="\n") as file:
        file.write(
            "#!/bin/sh\n"
            "# Stops a commit that would add a secret. Delete this file to remove it.\n"
            f"exec {_command()}\n"
        )
    target.chmod(0o755)
    return target


def _command() -> str:
    # With -P, Python does not load modules from the repository itself.
    python = Path(sys.executable).as_posix()
    return f"{shlex.quote(python)} -P -m leaktrail.cli staged"
