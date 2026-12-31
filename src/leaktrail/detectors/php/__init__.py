"""Find risky patterns in PHP code."""

import tomllib
from dataclasses import dataclass
from functools import cache
from importlib import resources

from leaktrail.detectors.php import checks

SUFFIXES = (".php", ".phtml", ".inc", ".php5", ".php7", ".php8")


@dataclass(frozen=True)
class CodeRule:
    id: str
    name: str
    severity: str
    description: str
    fix: tuple[str, ...]


@dataclass(frozen=True)
class Problem:
    rule: CodeRule
    confidence: str  # "high" or "low"
    line: int


@cache
def rules() -> dict[str, CodeRule]:
    source = resources.files("leaktrail").joinpath("rules/php.toml")
    entries = tomllib.loads(source.read_text(encoding="utf-8"))["rules"]
    return {
        entry["id"]: CodeRule(**{**entry, "fix": tuple(entry["fix"])})
        for entry in entries
    }


def is_php(path: str) -> bool:
    return path.lower().endswith(SUFFIXES)


def find(text: str) -> list[Problem]:
    """Return at most one problem of each kind per line, in order.

    Raises lexer.TooDeep if the code is nested too deeply to be checked.
    """
    problems: dict[tuple[int, str], Problem] = {}
    line, position = 1, 0
    for start, rule_id, is_sure in sorted(checks.find(text)):
        line += text.count("\n", position, start)
        position = start
        known = problems.get((line, rule_id))
        if known is None or (is_sure and known.confidence == "low"):
            problems[line, rule_id] = Problem(
                rules()[rule_id], "high" if is_sure else "low", line
            )
    return list(problems.values())
