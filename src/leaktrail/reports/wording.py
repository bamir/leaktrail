"""Wording shared by the reports that people read."""

from leaktrail.findings import (
    CodeFinding, DependencyFinding, Location, MaliciousFinding, Origin, Vulnerability,
)
from leaktrail.scanner import ScanResult


def escape(text: str) -> str:
    """Make invisible and control characters in repository text visible.

    A file name can contain codes that move the cursor, recolor the screen or
    reverse the text, which could hide a finding.
    """
    return "".join(
        character
        if character.isprintable()
        else character.encode("unicode_escape").decode()
        for character in text
    )


def origin(first: Origin | None, action: str = "added") -> str:
    if first is None:
        return f"{action} by: unknown"
    date = (first.date or "an unknown date")[:16].replace("T", " ")
    if not first.exact:
        return (
            f"{action} in or before commit {first.commit[:10]} ({date}), "
            "older history is missing"
        )
    source = f"commit {first.commit[:10]}" if first.commit else "a tag message"
    author = f"{escape(first.author)} <{escape(first.email)}>"
    return f"{action} by {author} on {date} in {source}"


_MAX_BRANCHES = 5


def presence(finding: MaliciousFinding) -> tuple[str, str]:
    """Where the code is now, as one word and as a description."""
    if finding.still_present:
        return "current", "Still in the code"
    if finding.branches:
        return "branch", "Still on another branch"
    if finding.still_present is None or finding.branches is None:
        return "unknown", "Unknown if still in the code"
    return "history", "History only"


def branches(finding: MaliciousFinding) -> str | None:
    if not finding.branches:
        return None
    more = len(finding.branches) - _MAX_BRANCHES
    return (
        f"in the last commit of: {', '.join(map(escape, finding.branches[:_MAX_BRANCHES]))}"
        + (f" and {more} more branches" if more > 0 else "")
    )


def group(locations: tuple[Location, ...]) -> list[list[Location]]:
    """One group for each file or message, however many versions a file has."""
    groups: dict[tuple[str, ...], list[Location]] = {}
    for location in locations:
        # Two messages are never versions of the same thing.
        version = "" if location.kind == "file" else location.object_id
        groups.setdefault((location.kind, location.path, version), []).append(location)
    return list(groups.values())


def place(versions: list[Location]) -> str:
    """Describe one group."""
    # Locations in the current code come first, so this is the one to fix.
    location = versions[0]
    short_id = location.object_id[:10]
    if location.kind == "file":
        count = len({other.object_id for other in versions})
        more = f", and {count - 1} other versions" if count > 1 else ""
        return f"{escape(location.path)}:{location.line} (file version {short_id}{more})"
    name = f" {escape(location.path)}" if location.path else ""
    return f"{location.kind}{name}, line {location.line} ({short_id})"


def standards(finding: CodeFinding) -> str:
    """What other tools and audits call this kind of problem."""
    return ", ".join(name for name in (
        finding.cwe, f"OWASP {finding.owasp}" if finding.owasp else "") if name)


def is_setting(finding: CodeFinding) -> bool:
    return finding.rule_id.startswith("cfg-")


def ecosystem(finding: DependencyFinding) -> str:
    kind = finding.ecosystem.partition(":")[2].lower()
    if kind:  # "WordPress:Plugin"
        return f"WordPress {kind}"
    return "WordPress" if finding.ecosystem == "WordPress" else f"{finding.ecosystem} package"


def remedy(weakness: Vulnerability) -> str:
    if weakness.fixed:
        return f"fixed in {escape(weakness.fixed)}"
    if weakness.last_affected:
        return f"known to affect versions up to {escape(weakness.last_affected)}"
    return "no fixed version known"


def summary(result: ScanResult) -> list[str]:
    stats = result.stats
    lines = [
        f"Scanned {stats.files} file versions and {stats.messages} messages.",
        f"Found {len(result.findings)} possible secrets, "
        f"{sum(f.still_present is True for f in result.findings)} still in the code.",
        f"Found {len(result.malicious_findings)} signs of malicious code, "
        f"{sum(presence(f)[0] in ('current', 'branch') for f in result.malicious_findings)} "
        "still in the code or on a branch.",
        f"Checked {result.code_files} current files with code or settings, and found "
        f"{len(result.code_findings)} places with risky code or settings.",
    ]
    if result.dependencies is not None:
        lines.append(
            f"Read {result.dependencies} dependencies with an exact version, "
            f"{len(result.dependency_findings)} of them with known weaknesses."
        )
    if result.baseline_hidden is not None:
        lines.append(
            f"Left out {result.baseline_hidden} findings that are in the baseline. "
            "The other numbers count only new ones."
        )
    if stats.skipped_binary or stats.skipped_large:
        lines.append(
            f"Skipped {stats.skipped_binary} binary files and "
            f"{stats.skipped_large} items above the size limit."
        )
    return lines


def warnings(result: ScanResult) -> list[str]:
    """Reasons why the results may be incomplete."""
    lines = []
    if result.stats.missing:
        lines.append(
            f"{result.stats.missing} objects are missing from this copy and were "
            "not scanned. Make a full clone to scan everything."
        )
    if result.is_shallow:
        lines.append(
            "this is a shallow clone, so older history was not scanned. "
            "Run 'git fetch --unshallow' first to scan everything."
        )
    if not result.context_complete:
        lines.append(
            "git could not read part of the history, so some findings do "
            "not show who added them or whether they are still in the code."
        )
    if not result.code_complete:
        lines.append(
            "some current files could not be checked for risky code or settings."
        )
    if result.dependencies_unpinned:
        lines.append(
            f"{result.dependencies_unpinned} dependencies were not looked up, because "
            "their exact version is not known. Commit a lock file to include them."
        )
    if not result.dependencies_complete:
        lines.append(
            "some dependencies were not checked, because a file could not be read "
            "or osv.dev did not answer. Finding none does not mean there are none."
        )
    return lines
