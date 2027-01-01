"""Read the part of YAML that build and deployment files use.

Python has no YAML reader of its own. This one goes through the lines once and
tells where each value is. It does not understand everything: lists and objects
written on one line stay text, and anchors are not followed.
"""

import re
from collections.abc import Iterator
from typing import NamedTuple

from leaktrail.detectors.code.language import MAX_DEPTH, TooDeep

_LINE = re.compile(r"[^\n]*\n?")
# A list mark, or a name. The name ends at the first colon with a space after it.
_MARK = re.compile(r"-(?=[ \t\r\n]|$)[ \t]*")
_KEY = re.compile(r"""("[^"\n]*"|'[^'\n]*'|[^\s#"'\[{][^:\n]*(?::[^:\s][^:\n]*)*):(?=\s|$)[ \t]*""")
_QUOTED = re.compile(r'"(?:[^"\\\n]|\\.)*"' r"|'[^'\n]*'")
_BLOCK = re.compile(r"[|>][-+0-9]{0,3}\s*(?:#.*)?$")


class Entry(NamedTuple):
    """One value, or one name without a value of its own."""

    # Names, and a number for each item of a list. Every item has its own number.
    path: tuple[str | int, ...]
    value: str  # without quotes and comments. Text of several lines stays as it is
    start: int  # of the value in the file
    document: int  # a file can hold several, with --- between them

    @property
    def key(self) -> str:
        """The last name, also for an item of a list with that name."""
        return next((part for part in reversed(self.path) if isinstance(part, str)), "")


def read(text: str) -> Iterator[Entry]:
    """Yield the values in order. Raises TooDeep if they are nested too deeply."""
    open_: list[tuple[int, str | int]] = []  # how far each name is indented
    items = document = 0
    block: tuple[int, tuple[str | int, ...], int] | None = None  # text of several lines
    block_end = 0
    for line in _LINE.finditer(text):
        content, start = line.group(), line.start()
        if not content:
            break
        stripped = content.strip()
        indent = len(content) - len(content.lstrip(" \t"))
        if block is not None:
            if not stripped or indent > block[0]:
                block_end = line.end()
                continue
            yield Entry(block[1], text[block[2] : block_end], block[2], document)
            block = None
        if not stripped or stripped.startswith("#"):
            continue
        if content.startswith("---"):
            document += 1
            open_.clear()
            continue
        position = indent
        while mark := _MARK.match(content, position):
            _leave(open_, position, is_item=True)
            items += 1
            open_.append((position, items))
            position = mark.end()
            if len(open_) > MAX_DEPTH:
                raise TooDeep
        owner = position
        if key := _KEY.match(content, position):
            _leave(open_, position)
            open_.append((position, key.group(1).strip("\"' ")))
            position = key.end()
        else:
            # An item, or a line that goes on with the value before it.
            owner = open_[-1][0] if open_ else 0
        if len(open_) > MAX_DEPTH:
            raise TooDeep
        path = tuple(name for _, name in open_)
        rest = content[position:].rstrip()
        if _BLOCK.match(rest):
            block = (owner, path, line.end())
            block_end = line.end()
            continue
        yield Entry(path, _plain(rest), start + position, document)
    if block is not None:
        yield Entry(block[1], text[block[2] : block_end], block[2], document)


def _leave(open_: list[tuple[int, str | int]], indent: int, is_item: bool = False) -> None:
    """Forget the names that ended before something with this indentation."""
    while open_ and (
        open_[-1][0] > indent
        # A list may be indented as far as the name that it belongs to.
        or open_[-1][0] == indent and not (is_item and isinstance(open_[-1][1], str))
    ):
        open_.pop()


def _plain(value: str) -> str:
    if quoted := _QUOTED.match(value):
        return quoted.group()[1:-1]
    if value.startswith("#"):
        return ""
    return value.partition(" #")[0].rstrip()


def texts(value: str) -> list[str]:
    """The texts in a value that is a list on one line, or the value itself."""
    if value.startswith("[") and value.endswith("]"):
        return [part.strip().strip("\"'") for part in value[1:-1].split(",")]
    return [value]
