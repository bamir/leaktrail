"""The finding model. Secrets are masked here, so no report can skip it."""

import re
from dataclasses import dataclass

MASK = "********"
SEVERITIES = ("critical", "high", "medium", "low")

_SHOWN = 4
_LONG_ENOUGH = 20


@dataclass(frozen=True)
class Finding:
    """One place where a secret was found. Never holds the raw value."""

    rule_id: str
    name: str
    severity: str
    confidence: str
    masked: str
    kind: str
    object_id: str
    path: str
    line: int
    fix: tuple[str, ...]


def mask(secret: str, confidence: str) -> str:
    """Hide a secret.

    Long keys in a known format keep their first characters, which are usually
    a public prefix such as ``ghp_``. Anything that could be a password is
    hidden completely, including its length.
    """
    start = secret[:_SHOWN]
    if (
        confidence == "high"
        and len(secret) >= _LONG_ENOUGH
        and re.fullmatch(r"[A-Za-z0-9_-]+", start)
    ):
        return start + MASK
    return MASK
