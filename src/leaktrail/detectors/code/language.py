"""What every programming language that LeakTrail checks has in common."""

import tomllib
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import cache
from importlib import resources

# Real code never comes close to this. It limits memory for crafted files.
MAX_DEPTH = 200


class TooDeep(Exception):
    """The code is nested too deeply to be checked."""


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
def _load(file_name: str) -> dict[str, CodeRule]:
    source = resources.files("leaktrail").joinpath("rules", file_name)
    entries = tomllib.loads(source.read_text(encoding="utf-8"))["rules"]
    return {
        entry["id"]: CodeRule(**{**entry, "fix": tuple(entry["fix"])})
        for entry in entries
    }


@dataclass(frozen=True)
class Language:
    name: str
    suffixes: tuple[str, ...]
    rules_file: str
    # Takes the code and its path. Returns the position, the rule id and
    # whether it is certain, for each problem.
    check: Callable[[str, str], Iterable[tuple[int, str, bool]]]
    skipped: tuple[str, ...] = ()  # endings of files that nobody edits by hand

    def matches(self, path: str) -> bool:
        path = path.lower()
        return path.endswith(self.suffixes) and not path.endswith(self.skipped)

    def rules(self) -> dict[str, CodeRule]:
        return _load(self.rules_file)

    def find(self, text: str, path: str = "") -> list[Problem]:
        """Return at most one problem of each kind per line, in order.

        Raises TooDeep if the code is nested too deeply to be checked.
        """
        problems: dict[tuple[int, str], Problem] = {}
        line, position = 1, 0
        for start, rule_id, is_sure in sorted(self.check(text, path)):
            line += text.count("\n", position, start)
            position = start
            known = problems.get((line, rule_id))
            if known is None or (is_sure and known.confidence == "low"):
                problems[line, rule_id] = Problem(
                    self.rules()[rule_id], "high" if is_sure else "low", line
                )
        return list(problems.values())
