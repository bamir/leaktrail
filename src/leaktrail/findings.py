"""The finding model. Secrets are masked here, so no report can skip it."""

from dataclasses import dataclass

from leaktrail.detectors import MASK
from leaktrail.detectors.rules import Rule


@dataclass(frozen=True)
class Origin:
    """The first appearance of a secret in the history."""

    commit: str | None  # None when it was only found in a tag message
    author: str | None
    email: str | None
    date: str | None  # ISO 8601
    # False when older history is missing, so it may have been added earlier.
    exact: bool = True


@dataclass(frozen=True)
class Location:
    """One place where a secret was found."""

    kind: str  # "file", "commit message" or "tag message"
    object_id: str
    path: str
    line: int
    commit: str | None  # the first commit with this content at this path
    still_present: bool | None  # None when it is not known


@dataclass(frozen=True)
class Finding:
    """One secret, with every place it was found. Never holds the raw value."""

    rule_id: str
    name: str
    severity: str
    confidence: str
    masked: str
    still_present: bool | None  # in the files at HEAD; None when not known
    introduced: Origin | None
    locations: tuple[Location, ...]
    fix: tuple[str, ...]
    in_tests: bool = False  # only found in tests, documentation or examples


@dataclass(frozen=True)
class MaliciousFinding:
    """Code that looks planted, with every place in the history that has it.

    The code itself is left out, because it could contain a secret.
    """

    rule_id: str
    name: str
    severity: str
    confidence: str
    still_present: bool | None  # in the files at HEAD; None when not known
    # The branches whose last commit has it. None when not known.
    branches: tuple[str, ...] | None
    introduced: Origin | None
    locations: tuple[Location, ...]
    description: str
    fix: tuple[str, ...]
    in_tests: bool = False  # only found in tests, documentation or examples


@dataclass(frozen=True)
class CodeFinding:
    """Risky code in a file at HEAD.

    The code itself is left out, because the line could contain a secret.
    """

    rule_id: str
    name: str
    severity: str
    confidence: str
    path: str
    line: int
    object_id: str
    last_changed: Origin | None  # the commit that last changed the line
    description: str
    fix: tuple[str, ...]
    in_tests: bool = False  # in tests, documentation or examples
    cwe: str = ""  # the kind of weakness, such as CWE-89
    owasp: str | None = None  # its group in the OWASP Top 10, if it is in one


@dataclass(frozen=True)
class Vulnerability:
    """A published weakness of a dependency. The text comes from OSV."""

    id: str
    aliases: tuple[str, ...]  # its names in other databases
    summary: str
    severity: str
    fixed: str | None  # the first version without it
    last_affected: str | None  # known only when the fixed version is not
    url: str


@dataclass(frozen=True)
class DependencyFinding:
    """One version of a dependency that has published weaknesses."""

    ecosystem: str
    name: str
    version: str
    severity: str  # that of the most serious weakness
    development: bool  # True when it is only used for development
    paths: tuple[str, ...]  # the files at HEAD that name it
    fixed_version: str | None  # no listed weakness is known to affect it
    # Set instead when only a version beyond this one can be safe.
    newer_than: str | None
    vulnerabilities: tuple[Vulnerability, ...]
    fix: tuple[str, ...]


def mask(secret: str, rule: Rule) -> str:
    """Hide a secret.

    Only a prefix that is the same for everyone, such as ``ghp_``, stays
    visible. It is taken from the rule's keywords, which are public. Anything
    that could be a password is hidden completely, including its length.
    """
    if rule.confidence == "high":
        for keyword in sorted(rule.keywords, key=len, reverse=True):
            if secret.lower().startswith(keyword):
                return secret[: len(keyword)] + MASK
    return MASK
