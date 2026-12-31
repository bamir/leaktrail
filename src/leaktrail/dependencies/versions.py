"""Compare version numbers of any ecosystem, closely enough for ranges.

The rules are those of version_compare in PHP, which WordPress uses. They give
the usual order for semantic versions too. Zeros at the end make no difference.
"""

import functools
import re
from collections.abc import Iterable

_PART = re.compile(r"\d+|[a-z]+")
# Any other word comes before all of these. A number comes after "rc".
_WORDS = {"dev": 1, "alpha": 2, "a": 2, "beta": 3, "b": 3, "rc": 4, "c": 4,
          "": 5, "pl": 7, "p": 7, "post": 7}
_NUMBER = 6
_NOTHING = (_WORDS[""], 0)


def is_version(text: str) -> bool:
    return re.match(r"[vV]?\d", text) is not None


def compare(first: str, second: str) -> int:
    """Return a number below, equal to or above zero."""
    a, b = _parts(first), _parts(second)
    length = max(len(a), len(b))
    a += [_NOTHING] * (length - len(a))
    b += [_NOTHING] * (length - len(b))
    return (a > b) - (a < b)


key = functools.cmp_to_key(compare)


def contains(events: Iterable[dict], version: str) -> bool:
    """Whether a version is in a range, as the OSV format describes it."""
    found = [(value, kind) for event in events for kind, value in event.items()
             if isinstance(value, str) and is_version(value)]
    found.sort(key=lambda entry: key(entry[0]))
    affected = False
    for value, kind in found:
        order = compare(version, value)
        if kind == "introduced" and order >= 0:
            affected = True
        elif kind == "fixed" and order >= 0 or kind == "last_affected" and order > 0:
            affected = False
    return affected


def _parts(version: str) -> list[tuple[int, int]]:
    # What follows a plus only names the build.
    text = version.lower().removeprefix("v").partition("+")[0]
    parts = [
        (_NUMBER, int(part)) if part.isdigit() else (_WORDS.get(part, 0), 0)
        for part in _PART.findall(text)
    ]
    # Leave out the zeros at the end of the number, so that 1.0 equals 1.0.0.
    end = next((i for i, part in enumerate(parts) if part[0] != _NUMBER), len(parts))
    start = end
    while start > 0 and parts[start - 1] == (_NUMBER, 0):
        start -= 1
    return parts[:start] + parts[end:]
