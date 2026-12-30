"""Find secrets in a piece of text."""

from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field

from leaktrail.detectors import filters, generic
from leaktrail.detectors.rules import Rule, load_rules

MASK = "********"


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
        for found in self._known(text):
            matches = _merge(matches, found)
        for spans in generic.find(text, path):
            matches = _merge(
                matches,
                (Match(generic.RULE, start, end, text[start:end]) for start, end in spans),
            )
        return matches

    def redact(self, text: str) -> str:
        """Hide secrets in text that will be shown, such as a file name."""
        # Read it like a configuration file, so that a password without quotes
        # is hidden too. Hiding too much is better than showing a secret.
        for match in reversed(self.find(text, ".env")):
            text = text[: match.start] + MASK + text[match.end :]
        return text

    def _known(self, text: str) -> Iterator[Iterator[Match]]:
        """Yield the matches of each rule that applies."""
        lowered = text.lower()
        for rule in self.rules:
            if any(keyword in lowered for keyword in rule.keywords):
                yield _apply(rule, text)


def _apply(rule: Rule, text: str) -> Iterator[Match]:
    for found in rule.pattern.finditer(text):
        secret = found.group(1)
        if filters.entropy(secret) < rule.min_entropy:
            continue
        if filters.is_placeholder(secret):
            continue
        yield Match(rule, found.start(1), found.end(1), secret)


def _merge(kept: list[Match], new: Iterable[Match]) -> list[Match]:
    """Add new matches, except where they overlap one that is already kept.

    Specific rules run first, so they win. Both inputs are in order of
    position, which keeps this fast for a file with very many matches.
    """
    added = []
    index = 0
    for match in new:
        while index < len(kept) and kept[index].end <= match.start:
            index += 1
        if index == len(kept) or kept[index].start >= match.end:
            added.append(match)
    return sorted(kept + added, key=lambda match: match.start) if added else kept
