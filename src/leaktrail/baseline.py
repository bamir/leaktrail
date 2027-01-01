"""Remember known findings, so that later scans show only new ones.

The file holds no secret and no hash of one, because a hash of a weak password
can be guessed. A secret is recognized by a place where it was found: a file
version never changes, and stays in the history when the file is edited.
"""

import json
from collections import Counter

from leaktrail.detectors.malicious import WHOLE_FILE
from leaktrail.findings import CodeFinding, DependencyFinding, Finding, MaliciousFinding
from leaktrail.scanner import ScanResult

FORMAT_VERSION = 1


class BaselineError(ValueError):
    """The file is not a baseline."""


def render(result: ScanResult) -> str:
    # The paths of secrets are only there for people who read the file.
    baseline = {
        "format_version": FORMAT_VERSION,
        "secrets": _places(result.findings),
        "malicious": _places(result.malicious_findings),
        "code": [
            {"rule_id": rule_id, "path": path, "commit": commit, "count": count}
            for (rule_id, path, commit), count in sorted(
                Counter(_code_key(finding) for finding in result.code_findings).items()
            )
        ],
        "dependencies": [
            {"ecosystem": ecosystem, "name": name, "version": version,
             "vulnerabilities": sorted(weakness.id for weakness in finding.vulnerabilities)}
            for finding in result.dependency_findings
            for ecosystem, name, version in [_dependency_key(finding)]
        ],
    }
    return json.dumps(baseline, indent=2, ensure_ascii=True)


def _places(findings: list[Finding] | list[MaliciousFinding]) -> list[dict]:
    return [
        {"rule_id": rule_id, "object_id": object_id, "line": line, "path": path}
        for rule_id, object_id, line, path in sorted({
            (finding.rule_id, place.object_id, place.line, place.path)
            for finding in findings for place in finding.locations
        })
    ]


def hide_known(result: ScanResult, text: str) -> None:
    """Take the findings of a baseline out of a result, and count them."""
    try:
        baseline = json.loads(text)
        if baseline["format_version"] != FORMAT_VERSION:
            raise BaselineError("it was made by another version of LeakTrail")
        places = {
            (entry["rule_id"], entry["object_id"], entry["line"])
            # Files from before version 0.10 have no list of malicious code.
            for entry in [*baseline["secrets"], *baseline.get("malicious", [])]
        }
        code = Counter()
        for entry in baseline["code"]:
            code[entry["rule_id"], entry["path"], entry["commit"]] += int(entry["count"])
        weaknesses = {
            (entry["ecosystem"], entry["name"], entry["version"]):
            frozenset(entry["vulnerabilities"])
            for entry in baseline["dependencies"]
        }
    except BaselineError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise BaselineError("it is not a baseline file") from None

    before = _count(result)
    result.findings = [f for f in result.findings if not _is_known(f, places)]
    result.malicious_findings = [
        f for f in result.malicious_findings if not _is_known(f, places)
    ]
    new = []
    for finding in result.code_findings:
        key = _code_key(finding)
        if code[key] > 0:
            code[key] -= 1
        else:
            new.append(finding)
    result.code_findings = new
    # A weakness published since then makes the dependency a new finding.
    result.dependency_findings = [
        finding for finding in result.dependency_findings
        if not all(
            {weakness.id, *weakness.aliases} & weaknesses.get(_dependency_key(finding), set())
            for weakness in finding.vulnerabilities
        )
    ]
    result.baseline_hidden = before - _count(result)


def _is_known(finding: Finding | MaliciousFinding, places: set[tuple[str, str, int]]) -> bool:
    # One place is enough, because the others are copies of the same thing. Only
    # for findings about a whole file, every version has to be known.
    enough = all if finding.rule_id in WHOLE_FILE else any
    return enough(
        (finding.rule_id, place.object_id, place.line) in places
        for place in finding.locations
    )


def _code_key(finding: CodeFinding) -> tuple[str, str, str]:
    # Line numbers change when other lines are added, but not the commit that
    # last changed the line.
    commit = finding.last_changed.commit if finding.last_changed else None
    return finding.rule_id, finding.path, commit or ""


def _dependency_key(finding: DependencyFinding) -> tuple[str, str, str]:
    return finding.ecosystem, finding.name, finding.version


def _count(result: ScanResult) -> int:
    return (
        len(result.findings) + len(result.malicious_findings)
        + len(result.code_findings) + len(result.dependency_findings)
    )
