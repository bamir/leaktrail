"""The finding model. Secrets are masked here, so no report can skip it."""

from dataclasses import dataclass

from leaktrail.detectors import MASK
from leaktrail.detectors.rules import Rule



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
