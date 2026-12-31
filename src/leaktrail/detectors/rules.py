"""Load detection rules. See docs/RULES.md for the format."""

import re
import tomllib
from dataclasses import dataclass
from importlib import resources

SEVERITIES = ("critical", "high", "medium", "low")

_REQUIRED = {"id", "name", "pattern", "keywords", "severity", "confidence", "fix"}
_OPTIONAL = {"min_entropy", "severity_in_tests"}


class RuleError(ValueError):
    """A rule file is not valid."""


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    pattern: re.Pattern[str]
    keywords: tuple[str, ...]
    severity: str
    confidence: str
    fix: tuple[str, ...]
    min_entropy: float = 0.0
    # Used when a secret is only in tests or documentation. None changes nothing.
    severity_in_tests: str | None = None

    def severity_for(self, in_tests: bool) -> str:
        return self.severity_in_tests or self.severity if in_tests else self.severity


def load_rules() -> tuple[Rule, ...]:
    """Load the rules that ship with LeakTrail."""
    source = resources.files("leaktrail").joinpath("rules/known.toml")
    return parse_rules(source.read_text(encoding="utf-8"))


def parse_rules(text: str) -> tuple[Rule, ...]:
    rules = tuple(_parse(entry) for entry in tomllib.loads(text).get("rules", []))
    ids = [rule.id for rule in rules]
    if len(ids) != len(set(ids)):
        raise RuleError("two rules have the same id")
    return rules


def _parse(entry: dict) -> Rule:
    label = entry.get("id", "a rule without an id")
    if missing := _REQUIRED - entry.keys():
        raise RuleError(f"{label}: missing {', '.join(sorted(missing))}")
    if unknown := entry.keys() - _REQUIRED - _OPTIONAL:
        raise RuleError(f"{label}: unknown field {', '.join(sorted(unknown))}")
    if not {entry["severity"], entry.get("severity_in_tests", "low")} <= set(SEVERITIES):
        raise RuleError(f"{label}: unknown severity")
    if entry["confidence"] not in ("high", "low"):
        raise RuleError(f"{label}: unknown confidence")
    if not entry["keywords"] or not entry["fix"]:
        raise RuleError(f"{label}: keywords and fix must not be empty")
    try:
        pattern = re.compile(entry["pattern"])
    except re.error as error:
        raise RuleError(f"{label}: {error}") from None
    if pattern.groups < 1:
        raise RuleError(f"{label}: the pattern needs a group around the secret")
    return Rule(
        id=entry["id"],
        name=entry["name"],
        pattern=pattern,
        keywords=tuple(keyword.lower() for keyword in entry["keywords"]),
        severity=entry["severity"],
        confidence=entry["confidence"],
        fix=tuple(entry["fix"]),
        min_entropy=float(entry.get("min_entropy", 0.0)),
        severity_in_tests=entry.get("severity_in_tests"),
    )
