"""Run the detectors over a repository's history."""

import functools
import os
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field

from leaktrail import context
from leaktrail.dependencies import files, osv
from leaktrail.detectors import Detector, generic, malicious, standards
from leaktrail.detectors.code.language import Problem
from leaktrail.detectors.languages import language_of
from leaktrail.detectors.places import is_test_or_docs
from leaktrail.detectors.rules import SEVERITIES, Rule
from leaktrail.findings import (
    CodeFinding, DependencyFinding, Finding, MaliciousFinding, Vulnerability,
)
from leaktrail.history import (
    DEFAULT_MAX_BYTES, HistoryError, Item, ReadStats, Repository,
)
from leaktrail.workers import Checked, check_all


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    code_findings: list[CodeFinding] = field(default_factory=list)
    dependency_findings: list[DependencyFinding] = field(default_factory=list)
    stats: ReadStats = field(default_factory=ReadStats)
    code_files: int = 0  # current files that were checked for risky code
    # False when some current files could not be checked for risky code.
    code_complete: bool = True
    # Dependencies that were looked up. None when that was not asked for.
    dependencies: int | None = None
    # Dependencies that could not be looked up, for lack of an exact version.
    dependencies_unpinned: int = 0
    # False when a file could not be read, or OSV did not answer.
    dependencies_complete: bool = True
    # Findings left out because a baseline lists them. None without a baseline.
    baseline_hidden: int | None = None
    is_shallow: bool = False
    # False when git could not tell who added the secrets or what HEAD contains.
    context_complete: bool = True
    malicious_findings: list[MaliciousFinding] = field(default_factory=list)


@dataclass
class _Secret:
    """One secret while scanning. The raw value is not kept."""

    rule: Rule
    masked: str
    places: list[context.Place] = field(default_factory=list)


@dataclass
class _Suspect:
    """Code that looks malicious, while scanning."""

    rule_id: str
    is_sure: bool
    places: list[context.Place] = field(default_factory=list)


def scan(
    path: str | os.PathLike[str],
    max_bytes: int = DEFAULT_MAX_BYTES,
    detector: Detector | None = None,
    check_dependencies: bool = False,
    processes: int = 1,
) -> ScanResult:
    """Scan everything reachable from any branch or tag.

    Checking dependencies sends their names and versions to osv.dev. Nothing
    else uses the network.

    With more than one process, a large repository is checked on several
    processors at once. The calling program must then be safe to import, as
    described for the multiprocessing module of Python.
    """
    detector = detector or Detector()
    repository = Repository(path)
    result = ScanResult(is_shallow=repository.is_shallow)
    # Repeats are matched by a keyed hash. The key is never stored and changes
    # on every run, so a weak password cannot be guessed from the hash.
    key = secrets.token_bytes(32)
    found: dict[bytes, _Secret] = {}
    suspects: dict[bytes, _Suspect] = {}
    current, manifests = _current_files(repository, result, check_dependencies)
    dependencies = files.Dependencies()
    manifest_paths = {path for paths in manifests.values() for path in paths}
    problems: dict[str, list[tuple[bytes, Problem]]] = {}
    rules = {rule.id: rule for rule in (*generic.RULES, *detector.rules)}
    tasks = (
        (item, current.get(item.object_id) if item.kind == "file" else None)
        for item in repository.read(result.stats, max_bytes)
    )
    for item, checked in check_all(detector, key, tasks, processes):
        _add(item, checked, rules, found)
        for match in checked.suspects:
            suspect = suspects.setdefault(
                match.fingerprint, _Suspect(match.rule_id, match.is_sure)
            )
            suspect.places.append(
                context.Place(item.kind, item.object_id, item.path, match.line)
            )
        if checked.problems is not None:
            problems[item.object_id] = checked.problems
        if item.kind == "file":
            # Removed when read, so that what is left was too large or missing.
            for path in manifests.pop(item.object_id, ()):
                files.add(dependencies, path, item.text, manifest_paths)
    if len(problems) < len(current):  # too large, binary, missing or too deep
        result.code_complete = False
    result.code_files = sum(len(current[object_id]) for object_id in problems)

    redact = functools.lru_cache(maxsize=10_000)(detector.redact)
    known = context.load(
        repository,
        [place for group in (found, suspects) for entry in group.values()
         for place in entry.places],
        redact,
    )
    result.context_complete = known.complete
    result.findings = [_finding(secret, known) for secret in found.values()]
    result.findings.sort(key=_order)
    result.malicious_findings = _malicious_findings(repository, result, suspects, known)
    result.code_findings = _code_findings(repository, result, problems, redact)
    if check_dependencies:
        if manifests or dependencies.unreadable:
            result.dependencies_complete = False
        _check_dependencies(dependencies, result, redact)
    return result


def _malicious_findings(
    repository: Repository,
    result: ScanResult,
    suspects: dict[bytes, _Suspect],
    known: context.Context,
) -> list[MaliciousFinding]:
    files = {place.object_id for suspect in suspects.values() for place in suspect.places}
    branches = context.on_branches(
        repository, files, known.redact, malicious.is_document
    )
    if branches is None:
        result.context_complete = False
    findings = []
    for suspect in suspects.values():
        rule = malicious.rules()[suspect.rule_id]
        introduced, locations = known.describe(suspect.places, malicious.is_document)
        states = {location.still_present for location in locations}
        in_tests = all(is_test_or_docs(location.path) for location in locations)
        findings.append(MaliciousFinding(
            rule_id=rule.id,
            name=rule.name,
            # A sure sign stays as serious as it is, because attackers hide code
            # in tests too.
            severity=(
                _one_lower(rule.severity) if in_tests and not suspect.is_sure
                else rule.severity
            ),
            confidence="high" if suspect.is_sure else "low",
            still_present=True if True in states else None if None in states else False,
            branches=None if branches is None else tuple(sorted({
                name for place in suspect.places for name in branches.get(place.object_id, ())
            })),
            introduced=introduced,
            locations=locations,
            description=rule.description,
            fix=rule.fix,
            in_tests=in_tests,
        ))
    findings.sort(key=lambda finding: (
        SEVERITIES.index(finding.severity), finding.in_tests, finding.confidence == "low",
        finding.still_present is False, not finding.branches, finding.rule_id,
        finding.locations[0].path, finding.locations[0].line, finding.locations[0].object_id,
    ))
    return findings


def _current_files(
    repository: Repository, result: ScanResult, check_dependencies: bool
) -> tuple[dict[str, list[bytes]], dict[str, list[str]]]:
    """The paths of each file version at HEAD: code, and files with dependencies."""
    current: dict[str, list[bytes]] = {}
    manifests: dict[str, list[str]] = {}
    try:
        for object_id, path in repository.current_files():
            name = path.decode("utf-8", "replace")
            if language_of(name) is not None:
                current.setdefault(object_id, []).append(path)
            if check_dependencies and files.is_dependency_file(name):
                manifests.setdefault(object_id, []).append(name)
    except HistoryError:
        result.code_complete = False
        result.dependencies_complete = False
    return current, manifests


def _check_dependencies(
    dependencies: files.Dependencies, result: ScanResult, redact: Callable[[str], str]
) -> None:
    result.dependencies_unpinned = dependencies.unpinned
    # A name or version that looks like a secret must not leave this computer.
    packages = {
        package: paths for package, paths in dependencies.packages.items()
        if all(redact(part) == part for part in (package.name, package.version))
    }
    result.dependencies_unpinned += len(dependencies.packages) - len(packages)
    found, is_complete = osv.check(packages) if packages else ({}, True)
    result.dependencies_complete &= is_complete
    result.dependencies = len(packages)
    for package, weaknesses in found.items():
        fixed, newer_than = osv.safe_version(weaknesses)
        result.dependency_findings.append(DependencyFinding(
            ecosystem=(
                "WordPress" if package.name == "wordpress"
                and package.ecosystem == "Bitnami" else package.ecosystem
            ),
            name=package.name,
            version=package.version,
            severity=weaknesses[0].severity,
            development=all(packages[package].values()),
            paths=tuple(sorted({redact(path) for path in packages[package]})),
            fixed_version=fixed,
            newer_than=newer_than,
            vulnerabilities=tuple(weaknesses),
            fix=_update_steps(package.name, fixed, newer_than, weaknesses),
        ))
    result.dependency_findings.sort(key=lambda finding: (
        SEVERITIES.index(finding.severity), finding.development, finding.ecosystem,
        finding.name, finding.version,
    ))


def _update_steps(
    name: str, fixed: str | None, newer_than: str | None, weaknesses: list[Vulnerability]
) -> tuple[str, ...]:
    steps = []
    if fixed:
        steps.append(f"Update {name} to version {fixed} or later.")
    elif newer_than:
        steps.append(
            f"Update {name} to a version newer than {newer_than}. Check in its list of "
            "changes that the weaknesses are fixed. If there is no such version, stop "
            "using it or replace it."
        )
    if any(not (weakness.fixed or weakness.last_affected) for weakness in weaknesses):
        steps.append(
            "For a weakness without a known fixed version, ask its maker, or replace it."
        )
    return (*steps, "Test your project, then use the new version everywhere it runs.",
            "Commit the change and scan again.")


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
    in_tests = {path: is_test_or_docs(path.decode("utf-8", "replace")) for path in lines}
    findings = [
        CodeFinding(
            rule_id=problem.rule.id,
            name=problem.rule.name,
            severity=(
                _one_lower(problem.rule.severity) if in_tests[path]
                else problem.rule.severity
            ),
            confidence=problem.confidence,
            path=redact(path.decode("utf-8", "replace")),
            line=problem.line,
            object_id=object_id,
            last_changed=origins.get((path, problem.line)),
            description=problem.rule.description,
            fix=problem.rule.fix,
            in_tests=in_tests[path],
            cwe=f"CWE-{problem.rule.cwe}",
            owasp=standards.owasp(problem.rule.cwe),
        )
        for object_id, found in problems.items()
        for path, problem in found
    ]
    findings.sort(
        key=lambda finding: (
            SEVERITIES.index(finding.severity),
            finding.in_tests,
            finding.confidence == "low",
            finding.path,
            finding.line,
            finding.rule_id,
        )
    )
    return findings


def _add(
    item: Item, checked: Checked, rules: dict[str, Rule], found: dict[bytes, _Secret]
) -> None:
    for match in checked.found:
        rule = rules[match.rule_id]
        secret = found.get(match.fingerprint)
        if secret is None:
            secret = found[match.fingerprint] = _Secret(rule, match.masked)
        elif _rank(rule) < _rank(secret.rule):
            # The same value can match a specific rule in one place and look
            # like any password in another. Keep the more serious description.
            secret.rule, secret.masked = rule, match.masked
        secret.places.append(
            context.Place(item.kind, item.object_id, item.path, match.line)
        )


def _finding(secret: _Secret, known: context.Context) -> Finding:
    introduced, locations = known.describe(secret.places)
    states = {location.still_present for location in locations}
    # One place in ordinary code, or in a message, is enough to keep the severity.
    in_tests = all(
        location.kind == "file" and is_test_or_docs(location.path)
        for location in locations
    )
    return Finding(
        rule_id=secret.rule.id,
        name=secret.rule.name,
        severity=secret.rule.severity_for(in_tests),
        confidence=secret.rule.confidence,
        masked=secret.masked,
        still_present=True if True in states else None if None in states else False,
        introduced=introduced,
        locations=locations,
        fix=secret.rule.fix,
        in_tests=in_tests,
    )


def _one_lower(severity: str) -> str:
    return SEVERITIES[min(SEVERITIES.index(severity) + 1, len(SEVERITIES) - 1)]


def _rank(rule: Rule) -> tuple[int, bool]:
    return SEVERITIES.index(rule.severity), rule.confidence == "low"


def _order(finding: Finding) -> tuple:
    first = finding.locations[0]
    return (
        SEVERITIES.index(finding.severity),
        finding.in_tests,
        finding.still_present is False,
        first.path,
        first.object_id,
        first.line,
    )
