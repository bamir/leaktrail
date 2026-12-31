"""Plain text report for the terminal."""

from leaktrail.findings import Location
from leaktrail.reports import wording
from leaktrail.reports.wording import escape as escape
from leaktrail.scanner import ScanResult

_MAX_PLACES = 5
_STATUS = {
    True: "STILL IN THE CODE",
    False: "history only",
    None: "unknown if still in the code",
}


def render(result: ScanResult) -> str:
    lines = []
    for finding in result.findings:
        lines += [
            f"{finding.severity.upper()}  {finding.name}  {finding.masked}  "
            f"{_STATUS[finding.still_present]}",
            f"  {wording.origin(finding.introduced)}",
            *_places(finding.locations),
            f"  rule: {finding.rule_id}, confidence: {finding.confidence}",
            "",
        ]
    for finding in result.code_findings:
        lines += [
            f"{finding.severity.upper()}  {finding.name}",
            f"  {wording.escape(finding.path)}:{finding.line}",
            f"  {finding.description}",
            f"  {wording.origin(finding.last_changed, 'line last changed')}",
            f"  rule: {finding.rule_id}, confidence: {finding.confidence}",
            "",
        ]
    lines += wording.summary(result)
    lines += [f"WARNING: {warning}" for warning in wording.warnings(result)]
    if result.findings:
        lines += [
            "Revoke or replace every real secret, even if it was deleted from the code."
        ]
    if result.findings or result.code_findings:
        lines += [
            "For steps to fix each one, add: --format html --output leaktrail-report.html",
        ]
    return "\n".join(lines)


def _places(locations: tuple[Location, ...]) -> list[str]:
    groups = wording.group(locations)
    lines = [f"  {wording.place(group)}" for group in groups[:_MAX_PLACES]]
    if len(groups) > _MAX_PLACES:
        lines.append(f"  and {len(groups) - _MAX_PLACES} more places")
    return lines
