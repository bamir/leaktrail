"""Plain text report for the terminal."""

from leaktrail.findings import CodeFinding, Finding, Location, MaliciousFinding
from leaktrail.reports import wording
from leaktrail.reports.wording import escape as escape
from leaktrail.scanner import ScanResult
from leaktrail.staged import StagedResult

_MAX_PLACES = 5
_MAX_WEAKNESSES = 5
_STATUS = {
    True: "STILL IN THE CODE",
    False: "history only",
    None: "unknown if still in the code",
}


def render(result: ScanResult) -> str:
    lines = []
    for finding in result.malicious_findings:
        status, label = wording.presence(finding)
        branches = wording.branches(finding)
        lines += [
            f"{finding.severity.upper()}  {finding.name}  "
            f"{label.upper() if status in ('current', 'branch') else label.lower()}",
            f"  {finding.description}",
            f"  {wording.origin(finding.introduced)}",
            *_places(finding.locations),
            *([f"  {branches}"] if branches else []),
            *_in_tests(finding, "only found"),
            f"  rule: {finding.rule_id}, confidence: {finding.confidence}",
            "",
        ]
    for finding in result.findings:
        lines += [
            f"{finding.severity.upper()}  {finding.name}  {finding.masked}  "
            f"{_STATUS[finding.still_present]}",
            f"  {wording.origin(finding.introduced)}",
            *_places(finding.locations),
            *_in_tests(finding, "only found"),
            f"  rule: {finding.rule_id}, confidence: {finding.confidence}",
            "",
        ]
    for finding in result.code_findings:
        lines += [
            f"{finding.severity.upper()}  {finding.name}",
            f"  {wording.escape(finding.path)}:{finding.line}",
            f"  {finding.description}",
            f"  {wording.origin(finding.last_changed, 'line last changed')}",
            *_in_tests(finding, "this file is"),
            f"  rule: {finding.rule_id}, confidence: {finding.confidence}",
            *([f"  {wording.standards(finding)}"] if wording.standards(finding) else []),
            "",
        ]
    for finding in result.dependency_findings:
        use = ", only used for development" if finding.development else ""
        paths = [wording.escape(path) for path in finding.paths]
        lines += [
            f"{finding.severity.upper()}  Dependency with known weaknesses  "
            f"{wording.escape(finding.name)} {wording.escape(finding.version)}",
            f"  {wording.ecosystem(finding)}{use}, named in {', '.join(paths[:_MAX_PLACES])}"
            + (f" and {len(paths) - _MAX_PLACES} more" if len(paths) > _MAX_PLACES else ""),
        ]
        for weakness in finding.vulnerabilities[:_MAX_WEAKNESSES]:
            lines.append(
                f"  {weakness.severity} {weakness.id}: {wording.escape(weakness.summary)} "
                f"({wording.remedy(weakness)})"
            )
        if len(finding.vulnerabilities) > _MAX_WEAKNESSES:
            lines.append(
                f"  and {len(finding.vulnerabilities) - _MAX_WEAKNESSES} more weaknesses"
            )
        if finding.fixed_version:
            lines.append(
                f"  update to {wording.escape(finding.fixed_version)} or later"
            )
        elif finding.newer_than:
            lines.append(
                f"  update to a version newer than {wording.escape(finding.newer_than)}"
            )
        lines.append("")
    lines += wording.summary(result)
    lines += [f"WARNING: {warning}" for warning in wording.warnings(result)]
    if result.malicious_findings:
        lines += [
            "Do not run code that looks malicious. Look at it in a text editor, and ask the "
            "person who added it.",
        ]
    if result.findings:
        lines += [
            "Revoke or replace every real secret, even if it was deleted from the code."
        ]
    if (
        result.findings or result.malicious_findings or result.code_findings
        or result.dependency_findings
    ):
        lines += [
            "For steps to fix each one, add: --format html --output leaktrail-report.html",
        ]
    return "\n".join(lines)


def render_staged(result: StagedResult) -> str:
    lines = []
    for finding in result.findings:
        lines += [
            f"{finding.severity.upper()}  {finding.name}  {finding.masked}",
            f"  {wording.escape(finding.path)}:{finding.line}",
            f"  rule: {finding.rule_id}, confidence: {finding.confidence}",
            "",
        ]
    lines += [
        f"WARNING: {wording.escape(path)} was not checked, because it is too large."
        for path in result.skipped
    ]
    lines.append(
        f"Checked {result.files} staged files, and found "
        f"{len(result.findings)} new possible secrets."
    )
    if result.findings:
        lines += [
            "Take each secret out of the file, and load it from an environment variable "
            "or a secret manager.",
            "If it was ever pushed or shared, revoke it too.",
            "If all of these are false alarms, commit with: git commit --no-verify",
        ]
    return "\n".join(lines)


def _in_tests(finding: Finding | MaliciousFinding | CodeFinding, start: str) -> list[str]:
    return [f"  {start} in tests, documentation or examples"] if finding.in_tests else []


def _places(locations: tuple[Location, ...]) -> list[str]:
    groups = wording.group(locations)
    lines = [f"  {wording.place(group)}" for group in groups[:_MAX_PLACES]]
    if len(groups) > _MAX_PLACES:
        lines.append(f"  and {len(groups) - _MAX_PLACES} more places")
    return lines
