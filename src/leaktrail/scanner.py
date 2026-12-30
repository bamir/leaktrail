"""Run the detectors over a repository's history."""

import os
from dataclasses import dataclass, field

from leaktrail.detectors import Detector
from leaktrail.detectors.rules import SEVERITIES
from leaktrail.findings import Finding, mask
from leaktrail.history import DEFAULT_MAX_BYTES, Item, ReadStats, Repository


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    stats: ReadStats = field(default_factory=ReadStats)
    is_shallow: bool = False


def scan(
    path: str | os.PathLike[str],
    max_bytes: int = DEFAULT_MAX_BYTES,
    detector: Detector | None = None,
) -> ScanResult:
    """Scan everything reachable from any branch or tag."""
    detector = detector or Detector()
    repository = Repository(path)
    result = ScanResult(is_shallow=repository.is_shallow)
    for item in repository.read(result.stats, max_bytes):
        result.findings.extend(_scan_item(detector, item))
    result.findings.sort(
        key=lambda f: (SEVERITIES.index(f.severity), f.path, f.object_id, f.line)
    )
    return result


def _scan_item(detector: Detector, item: Item) -> list[Finding]:
    matches = detector.find(item.text, item.path)
    if not matches:
        return []
    path = detector.redact(item.path)
    findings = []
    line, position = 1, 0
    for match in matches:
        line += item.text.count("\n", position, match.start)
        position = match.start
        findings.append(
            Finding(
                rule_id=match.rule.id,
                name=match.rule.name,
                severity=match.rule.severity,
                confidence=match.rule.confidence,
                masked=mask(match.secret, match.rule),
                kind=item.kind,
                object_id=item.object_id,
                path=path,
                line=line,
                fix=match.rule.fix,
            )
        )
    return findings
