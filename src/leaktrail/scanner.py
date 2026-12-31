"""Run the detectors over a repository's history."""

import functools
import hmac
import os
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field

from leaktrail import context
from leaktrail.detectors import Detector
from leaktrail.detectors.code import language_of
from leaktrail.detectors.code.language import Problem, TooDeep
from leaktrail.detectors.rules import SEVERITIES, Rule
from leaktrail.findings import CodeFinding, Finding, mask
from leaktrail.history import (
    DEFAULT_MAX_BYTES, HistoryError, Item, ReadStats, Repository,
)


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    code_findings: list[CodeFinding] = field(default_factory=list)
    stats: ReadStats = field(default_factory=ReadStats)
    code_files: int = 0  # current files that were checked for risky code
    # False when some current files could not be checked for risky code.
    code_complete: bool = True
    is_shallow: bool = False
    # False when git could not tell who added the secrets or what HEAD contains.
    context_complete: bool = True


@dataclass
class _Secret:
    """One secret while scanning. The raw value is not kept."""

    rule: Rule
    masked: str
    places: list[context.Place] = field(default_factory=list)


def scan(
    path: str | os.PathLike[str],
    max_bytes: int = DEFAULT_MAX_BYTES,
    detector: Detector | None = None,
) -> ScanResult:
    """Scan everything reachable from any branch or tag."""
    detector = detector or Detector()
    repository = Repository(path)
    result = ScanResult(is_shallow=repository.is_shallow)
    # Repeats are matched by a keyed hash. The key is never stored and changes
    # on every run, so a weak password cannot be guessed from the hash.
    key = secrets.token_bytes(32)
    found: dict[bytes, _Secret] = {}
    current = _current_code(repository, result)
    problems: dict[str, list[tuple[bytes, Problem]]] = {}
    for item in repository.read(result.stats, max_bytes):
        _scan_item(detector, item, key, found)
        if item.kind == "file" and item.object_id in current:
            try:
                problems[item.object_id] = _problems(item.text, current[item.object_id])
            except TooDeep:
                pass  # counted below
    if len(problems) < len(current):  # too large, binary, missing or too deep
        result.code_complete = False
    result.code_files = sum(len(current[object_id]) for object_id in problems)

    redact = functools.lru_cache(maxsize=10_000)(detector.redact)
    known = context.load(
        repository,
        [place for secret in found.values() for place in secret.places],
        redact,
    )
    result.context_complete = known.complete
    result.findings = [_finding(secret, known) for secret in found.values()]
    result.findings.sort(key=_order)
    result.code_findings = _code_findings(repository, result, problems, redact)
    return result


def _current_code(repository: Repository, result: ScanResult) -> dict[str, list[bytes]]:
    """The paths of each file version at HEAD, in the languages that are checked."""
    current: dict[str, list[bytes]] = {}
    try:
        for object_id, path in repository.current_files():
            if language_of(path.decode("utf-8", "replace")) is not None:
                current.setdefault(object_id, []).append(path)
    except HistoryError:
        result.code_complete = False
    return current


def _problems(text: str, paths: list[bytes]) -> list[tuple[bytes, Problem]]:
    """Check one file version. Copies of it can have names of different languages."""
    found: dict[tuple[str, str], list[Problem]] = {}
    problems = []
    for path in paths:
        name = path.decode("utf-8", "replace")
        language = language_of(name)
        key = language.name, name.rpartition(".")[2].lower()
        if key not in found:
            found[key] = language.find(text, name)
        problems += [(path, problem) for problem in found[key]]
    return problems


def _code_findings(
    repository: Repository,
    result: ScanResult,
    problems: dict[str, list[tuple[bytes, Problem]]],
    redact: Callable[[str], str],
) -> list[CodeFinding]:
    lines: dict[bytes, set[int]] = {}
    for found in problems.values():
        for path, problem in found:
            lines.setdefault(path, set()).add(problem.line)
    if not lines:
        return []
    origins, is_complete = context.last_changes(repository, lines, redact)
    result.context_complete &= is_complete
    findings = [
        CodeFinding(
            rule_id=problem.rule.id,
            name=problem.rule.name,
            severity=problem.rule.severity,
            confidence=problem.confidence,
            path=redact(path.decode("utf-8", "replace")),
            line=problem.line,
            object_id=object_id,
            last_changed=origins.get((path, problem.line)),
            description=problem.rule.description,
            fix=problem.rule.fix,
        )
        for object_id, found in problems.items()
        for path, problem in found
    ]
    findings.sort(
        key=lambda finding: (
            SEVERITIES.index(finding.severity),
            finding.confidence == "low",
            finding.path,
            finding.line,
            finding.rule_id,
        )
    )
    return findings


def _scan_item(
    detector: Detector, item: Item, key: bytes, found: dict[bytes, _Secret]
) -> None:
    line, position = 1, 0
    for match in detector.find(item.text, item.path):
        line += item.text.count("\n", position, match.start)
        position = match.start
        value = match.secret.encode("utf-8", "surrogatepass")
        fingerprint = hmac.digest(key, value, "sha256")
        secret = found.get(fingerprint)
        if secret is None:
            secret = found[fingerprint] = _Secret(
                match.rule, mask(match.secret, match.rule)
            )
        elif _rank(match.rule) < _rank(secret.rule):
            # The same value can match a specific rule in one place and look
            # like any password in another. Keep the more serious description.
            secret.rule, secret.masked = match.rule, mask(match.secret, match.rule)
        secret.places.append(
            context.Place(item.kind, item.object_id, item.path, line)
        )


def _finding(secret: _Secret, known: context.Context) -> Finding:
    introduced, locations = known.describe(secret.places)
    states = {location.still_present for location in locations}
    return Finding(
        rule_id=secret.rule.id,
        name=secret.rule.name,
        severity=secret.rule.severity,
        confidence=secret.rule.confidence,
        masked=secret.masked,
        still_present=True if True in states else None if None in states else False,
        introduced=introduced,
        locations=locations,
        fix=secret.rule.fix,
    )


def _rank(rule: Rule) -> tuple[int, bool]:
    return SEVERITIES.index(rule.severity), rule.confidence == "low"


def _order(finding: Finding) -> tuple:
    first = finding.locations[0]
    return (
        SEVERITIES.index(finding.severity),
        finding.still_present is False,
        first.path,
        first.object_id,
        first.line,
    )
