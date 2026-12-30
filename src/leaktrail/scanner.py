"""Run the detectors over a repository's history."""

import functools
import hmac
import os
import secrets
from dataclasses import dataclass, field

from leaktrail import context
from leaktrail.detectors import Detector
from leaktrail.detectors.rules import SEVERITIES, Rule
from leaktrail.findings import Finding, mask
from leaktrail.history import DEFAULT_MAX_BYTES, Item, ReadStats, Repository


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    stats: ReadStats = field(default_factory=ReadStats)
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
    for item in repository.read(result.stats, max_bytes):
        _scan_item(detector, item, key, found)

    known = context.load(
        repository,
        [place for secret in found.values() for place in secret.places],
        functools.lru_cache(maxsize=10_000)(detector.redact),
    )
    result.context_complete = known.complete
    result.findings = [_finding(secret, known) for secret in found.values()]
    result.findings.sort(key=_order)
    return result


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
