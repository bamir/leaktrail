"""Split PHP source into tokens. The code is only read, never run.

Every step moves forward through the text, so a crafted file cannot make this
slow. Comments are left out.
"""

import re
from collections.abc import Iterator
from typing import NamedTuple

VARIABLE = "variable"  # $name
NAME = "name"  # a word: function, class, constant or keyword
STRING = "string"  # a complete string without variables in it
TEXT = "text"  # a piece of a string that has variables in it
NUMBER = "number"
CAST = "cast"  # (int) and similar, which make any value harmless
SYMBOL = "symbol"
PAGE = "page"  # the HTML between two pieces of PHP code

# PHP code never comes close to this. It limits memory for crafted files.
MAX_DEPTH = 200


class TooDeep(Exception):
    """The code is nested too deeply to be checked."""


class Token(NamedTuple):
    kind: str
    value: str
    start: int


_OPEN_TAG = re.compile(r"<\?(?:php(?=\s|$)|=)", re.IGNORECASE)
_SPACE = re.compile(r"\s+")
_COMMENT_END = re.compile(r"[\r\n]|\?>")
_VARIABLE = re.compile(r"\$([^\W\d]\w*)")
_NAME = re.compile(r"\\?[^\W\d][\w\\]*")
_NUMBER = re.compile(r"\d\w*(?:\.\d\w*)?")
_CAST = re.compile(
    r"\([ \t]{0,9}(int|integer|float|double|real|bool|boolean|string|array|object|binary)"
    r"[ \t]{0,9}\)",
    re.IGNORECASE,
)
_HARMLESS_CASTS = frozenset("int integer float double real bool boolean".split())
_HEREDOC = re.compile(r"<<<[ \t]{0,9}([\"']?)([^\W\d]\w*)\1\r?\n")
_SYMBOL = re.compile(
    r"<=>|===|!==|\*\*=|\.\.\.|<<=|>>=|\?\?=|\?->"
    r"|->|=>|::|==|!=|<>|<=|>=|&&|\|\||\?\?|\?:|\+\+|--|\*\*|<<|>>"
    r"|\+=|-=|\*=|/=|\.=|%=|&=|\|=|\^=|\S"
)
_SINGLE_STOP = re.compile(r"['\\]")
_DOUBLE_STOP = re.compile(r"[\"\\$]")
_INTERPOLATION = re.compile(r"\$[^\W\d]|\$\{")
# Inside a string: "$name[key]" and "$name->property".
_SIMPLE_INDEX = re.compile(r"\[(?:'([^'\]\r\n]{0,99})'|(-?\w{1,99})|\$([^\W\d]\w{0,99}))\]")
_SIMPLE_PROPERTY = re.compile(r"\??->([^\W\d]\w*)")
_BRACED_NAME = re.compile(r"\$\{([^\W\d]\w*)")
_PLAIN = re.compile(r"[^\"`\\${\r\n]+")


class _Code:
    """PHP code, either between tags or in braces inside a string."""

    def __init__(self, in_string: bool) -> None:
        self.in_string = in_string
        self.braces = 0


class _Template:
    """A string that can contain variables."""

    def __init__(self, quote: str, label: str = "", raw: bool = False) -> None:
        self.quote = quote  # " or `, and empty for a heredoc
        self.label = label
        self.raw = raw


def tokens(text: str) -> Iterator[Token]:
    """Yield the tokens of a PHP file. Raises TooDeep for hostile nesting.

    A string with variables becomes the symbol ``"``, its parts, and ``"``
    again. A shell command in backticks uses that symbol instead.
    """
    position = 0
    while opened := _OPEN_TAG.search(text, position):
        yield Token(PAGE, text[position : opened.start()], position)
        if opened.group().endswith("="):
            yield Token(NAME, "echo", opened.start())
        position = yield from _code(text, opened.end())
        yield Token(SYMBOL, ";", position)


def _code(text: str, position: int) -> Iterator[Token]:
    """Yield tokens up to the closing tag, and return where it ends."""
    modes: list[_Code | _Template] = [_Code(in_string=False)]
    end = len(text)
    while position < end:
        mode = modes[-1]
        if len(modes) > MAX_DEPTH:
            raise TooDeep
        if isinstance(mode, _Template):
            position = yield from _template(text, position, mode, modes)
            continue
        character = text[position]
        if character.isspace():
            position = _SPACE.match(text, position).end()
        elif character == "$" and (found := _VARIABLE.match(text, position)):
            yield Token(VARIABLE, found.group(1), position)
            position = found.end()
        elif text.startswith("?>", position):
            return position + 2
        elif character == "/" and text.startswith("/*", position):
            closed = text.find("*/", position + 2)
            position = end if closed < 0 else closed + 2
        elif text.startswith("//", position) or (
            character == "#" and not text.startswith("#[", position)
        ):
            found = _COMMENT_END.search(text, position)
            position = found.start() if found else end
        elif character == "'":
            closed = _string_end(text, position + 1, _SINGLE_STOP)
            yield Token(STRING, text[position + 1 : closed], position)
            position = closed + 1
        elif character == '"':
            closed = _string_end(text, position + 1, _DOUBLE_STOP)
            if closed is None:
                yield Token(SYMBOL, '"', position)
                modes.append(_Template('"'))
                position += 1
            else:
                yield Token(STRING, text[position + 1 : closed], position)
                position = closed + 1
        elif character == "`":
            yield Token(SYMBOL, "`", position)
            modes.append(_Template("`"))
            position += 1
        elif character == "<" and (found := _HEREDOC.match(text, position)):
            yield Token(SYMBOL, '"', position)
            modes.append(_Template("", found.group(2), raw=found.group(1) == "'"))
            # The label can follow at once, so keep the line break.
            position = found.end() - 1
        elif character == "(" and (found := _CAST.match(text, position)):
            if found.group(1).lower() in _HARMLESS_CASTS:
                yield Token(CAST, found.group(1), position)
            position = found.end()
        elif found := _NAME.match(text, position):
            yield Token(NAME, found.group().rpartition("\\")[2], position)
            position = found.end()
        elif found := _NUMBER.match(text, position):
            yield Token(NUMBER, found.group(), position)
            position = found.end()
        else:
            symbol = _SYMBOL.match(text, position).group()
            if mode.in_string and symbol == "{":
                mode.braces += 1
            elif mode.in_string and symbol == "}":
                if mode.braces == 0:
                    modes.pop()
                    position += 1
                    continue
                mode.braces -= 1
            yield Token(SYMBOL, symbol, position)
            position += len(symbol)
    return position


def _string_end(text: str, position: int, stops: re.Pattern[str]) -> int | None:
    """Find the closing quote, or None if there is a variable before it."""
    while found := stops.search(text, position):
        position = found.start()
        if found.group() == "\\":
            position += 2
        elif found.group() != "$":
            return position
        elif _INTERPOLATION.match(text, position) or text[position - 1] == "{":
            return None
        else:
            position += 1
    return len(text)


def _template(
    text: str, position: int, mode: _Template, modes: list[_Code | _Template]
) -> Iterator[Token]:
    """Yield the next part of a string and return where it ends."""
    character = text[position]
    if mode.quote and character == mode.quote:
        yield Token(SYMBOL, mode.quote, position)
        modes.pop()
        return position + 1
    if character == "\n" and mode.label:
        found = _SPACE.match(text, position)
        # The closing label may be indented, and blank lines may come first.
        after = found.end()
        if text.startswith(mode.label, after) and not (
            text[after + len(mode.label) : after + len(mode.label) + 1].isalnum()
            or text[after + len(mode.label) : after + len(mode.label) + 1] == "_"
        ):
            yield Token(SYMBOL, '"', after)
            modes.pop()
            return after + len(mode.label)
        return after
    if character == "\\" and not mode.raw:
        if text.startswith(('"', "'"), position + 1):
            yield Token(TEXT, text[position + 1], position)
        return position + 2
    if not mode.raw:
        if text.startswith("{$", position):
            modes.append(_Code(in_string=True))
            return position + 1
        if found := _BRACED_NAME.match(text, position):
            yield Token(VARIABLE, found.group(1), position)
            modes.append(_Code(in_string=True))
            return found.end()
        if found := _VARIABLE.match(text, position):
            yield Token(VARIABLE, found.group(1), position)
            position = found.end()
            if index := _SIMPLE_INDEX.match(text, position):
                yield Token(SYMBOL, "[", position)
                if index.group(3):
                    yield Token(VARIABLE, index.group(3), position)
                else:
                    yield Token(STRING, index.group(1) or index.group(2) or "", position)
                yield Token(SYMBOL, "]", position)
                return index.end()
            if member := _SIMPLE_PROPERTY.match(text, position):
                yield Token(SYMBOL, "->", position)
                yield Token(NAME, member.group(1), position)
                return member.end()
            return position
    found = _PLAIN.match(text, position)
    if found is None:
        return position + 1
    yield Token(TEXT, found.group(), position)
    return found.end()
