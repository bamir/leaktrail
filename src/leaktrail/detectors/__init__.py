"""Find secrets in a piece of text."""

import bisect
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field

from leaktrail.detectors import filters, generic
from leaktrail.detectors.rules import Rule, load_rules
from leaktrail.findings import MASK


@dataclass(frozen=True)
class Match:
    """A detected secret. Holds the raw value, so it must not leave the scan."""

    rule: Rule
    start: int
    end: int
    secret: str = field(repr=False)


class Detector:
    def __init__(self, rules: Sequence[Rule] | None = None) -> None:
        self.rules = load_rules() if rules is None else tuple(rules)

    def find(self, text: str, path: str = "") -> list[Match]:
        """Return matches in order of position, at most one per piece of text."""
        matches: list[Match] = []
        for match in self._known(text):
            _add(matches, match)
        for start, end in generic.find(text, path):
            _add(matches, Match(generic.RULE, start, end, text[start:end]))
        return matches

    def redact(self, text: str) -> str:
        """Hide known secrets in text that will be shown, such as a file name."""
        for match in reversed(self.find(text)):
            text = text[: match.start] + MASK + text[match.end :]
        return text

    def _known(self, text: str) -> Iterator[Match]:
        lowered = text.lower()
        for rule in self.rules:
            if not any(keyword in lowered for keyword in rule.keywords):
                continue
            for found in re.finditer(rule.pattern, text):
                secret = found.group(1)
                if filters.entropy(secret) < rule.min_entropy:
                    continue
                if filters.is_placeholder(secret):
                    continue
                yield Match(rule, found.start(1), found.end(1), secret)


def _add(matches: list[Match], new: Match) -> None:
    """Keep the first match for any piece of text. Specific rules run first.

    The list stays sorted and free of overlaps, so only the neighbors matter.
    """
    index = bisect.bisect_left(matches, new.start, key=lambda match: match.start)
    if index > 0 and matches[index - 1].end > new.start:
        return
    if index < len(matches) and matches[index].start < new.end:
        return
    matches.insert(index, new)
