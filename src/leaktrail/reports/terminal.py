"""Plain text report for the terminal."""

from leaktrail.findings import Finding
from leaktrail.scanner import ScanResult


def render(result: ScanResult) -> str:
    lines = []
    for finding in result.findings:
        lines += [
            f"{finding.severity.upper()}  {finding.name}  {finding.masked}",
            f"  {_location(finding)}",
            f"  rule: {finding.rule_id}, confidence: {finding.confidence}",
            "",
        ]
    lines += _summary(result)
    return "\n".join(lines)


def escape(text: str) -> str:
    """Make text from the repository safe to print.

    A file name can contain codes that move the cursor or recolor the screen,
    which could hide a finding.
    """
    return "".join(
        character
        if character.isprintable()
        else character.encode("unicode_escape").decode()
        for character in text
    )


def _location(finding: Finding) -> str:
    short_id = finding.object_id[:10]
    if finding.kind == "file":
        return f"{escape(finding.path)}:{finding.line} (file version {short_id})"
    name = f" {escape(finding.path)}" if finding.path else ""
    return f"{finding.kind}{name}, line {finding.line} ({short_id})"


def _summary(result: ScanResult) -> list[str]:
    stats = result.stats
    lines = [
        f"Scanned {stats.files} file versions and {stats.messages} messages.",
        f"Found {len(result.findings)} possible secrets.",
    ]
    if stats.skipped_binary or stats.skipped_large:
        lines.append(
            f"Skipped {stats.skipped_binary} binary files and "
            f"{stats.skipped_large} items above the size limit."
        )
    if stats.missing:
        lines.append(
            f"WARNING: {stats.missing} objects are missing from this copy and were "
            "not scanned. Make a full clone to scan everything."
        )
    if result.is_shallow:
        lines.append(
            "WARNING: this is a shallow clone, so older history was not scanned. "
            "Run 'git fetch --unshallow' first to scan everything."
        )
    if result.findings:
        lines.append(
            "Revoke or replace every real secret, even if it was deleted from the code."
        )
    return lines
