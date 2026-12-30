"""Plain text report for the terminal."""

from leaktrail.findings import Finding, Location, Origin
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
            f"  {_origin(finding.introduced)}",
            *_places(finding.locations),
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


def _origin(origin: Origin | None) -> str:
    if origin is None:
        return "added by: unknown"
    date = (origin.date or "an unknown date")[:16].replace("T", " ")
    if not origin.exact:
        return (
            f"added in or before commit {origin.commit[:10]} ({date}), "
            "older history is missing"
        )
    source = f"commit {origin.commit[:10]}" if origin.commit else "a tag message"
    author = f"{escape(origin.author)} <{escape(origin.email)}>"
    return f"added by {author} on {date} in {source}"


def _places(locations: tuple[Location, ...]) -> list[str]:
    """One line for each file or message, however many versions a file has."""
    groups: dict[tuple[str, ...], list[Location]] = {}
    for location in locations:
        # Two messages are never versions of the same thing.
        version = "" if location.kind == "file" else location.object_id
        groups.setdefault((location.kind, location.path, version), []).append(location)
    lines = [f"  {_place(group)}" for group in list(groups.values())[:_MAX_PLACES]]
    if len(groups) > _MAX_PLACES:
        lines.append(f"  and {len(groups) - _MAX_PLACES} more places")
    return lines


def _place(group: list[Location]) -> str:
    # Locations in the current code come first, so this is the one to fix.
    location = group[0]
    short_id = location.object_id[:10]
    if location.kind == "file":
        versions = len({other.object_id for other in group})
        more = f", and {versions - 1} other versions" if versions > 1 else ""
        return f"{escape(location.path)}:{location.line} (file version {short_id}{more})"
    name = f" {escape(location.path)}" if location.path else ""
    return f"{location.kind}{name}, line {location.line} ({short_id})"


def _summary(result: ScanResult) -> list[str]:
    stats = result.stats
    lines = [
        f"Scanned {stats.files} file versions and {stats.messages} messages.",
        f"Found {len(result.findings)} possible secrets, "
        f"{sum(f.still_present is True for f in result.findings)} still in the code.",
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
    if not result.context_complete:
        lines.append(
            "WARNING: git could not read part of the history, so some findings do "
            "not show who added them or whether they are still in the code."
        )
    if result.findings:
        lines.append(
            "Revoke or replace every real secret, even if it was deleted from the code."
        )
    return lines
