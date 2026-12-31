"""Split source code into tokens, with everything in brackets as one group.

One lexer covers Python, JavaScript, TypeScript, Java, C# and Go, because they
differ mostly in how they write strings. The code is only read, never run.
Every step moves forward through the text, so a crafted file cannot make this
slow. Comments are left out.
"""

import re
from dataclasses import dataclass
from typing import NamedTuple

from leaktrail.detectors.code.language import TooDeep

NAME = "name"
STRING = "string"
NUMBER = "number"
SYMBOL = "symbol"
GROUP = "group"  # brackets and what is inside. The value is the opening bracket
TAG = "tag"  # the name of a JSX element
ATTRIBUTE = "attribute"  # of a JSX element. Ends with = if a value follows

# Groups with these values are not brackets: a string with values in it, and JSX.
TEMPLATE = '"'
ELEMENT = "<"

# Lower than for PHP, because groups are read by functions that call themselves.
MAX_NESTING = 100


class Token(NamedTuple):
    kind: str
    value: str
    start: int
    is_first: bool = False  # the first one on its line
    parts: "list[Token] | tuple[()]" = ()  # what is inside a group

    def is_symbol(self, *values: str) -> bool:
        return self.kind == SYMBOL and self.value in values

    def is_name(self, *values: str) -> bool:
        return self.kind == NAME and self.value in values

    def is_group(self, *values: str) -> bool:
        return self.kind == GROUP and self.value in values


@dataclass(frozen=True)
class Syntax:
    """How a language differs from the others."""

    quotes: str = "\"'"
    comment: str = "//"  # Python uses #
    triple_quotes: bool = False
    has_indentation: bool = False  # blocks are made by indentation
    has_regex: bool = False
    has_jsx: bool = False
    has_generics: bool = False  # Name<Type>
    has_preprocessor: bool = False  # lines that start with #
    prefixes: str = ""  # letters that can come before a string


_CLOSING = {")": "(", "]": "[", "}": "{"}
_SPACE = re.compile(r"[^\S\n]+")
_NAME = re.compile(r"[^\W\d][\w$]*|[$#][^\W\d][\w$]*|\$+")
_NUMBER = re.compile(r"\d[\w.]*")
_SYMBOL = re.compile(
    r">>>=|<<=|>>=|>>>|===|!==|\*\*=|//=|\?\?=|&&=|\|\|=|\.\.\.|=>|->|<-|:=|::|\?\."
    r"|\?\?|\?:|==|!=|<=|>=|&&|\|\||\+\+|--|\*\*|<<|>>|\+=|-=|\*=|/=|%=|&=|\|=|\^=|@="
    r"|//|\S"
)
_PREFIXED = re.compile(r"[@$]{1,4}(?=\")")  # in C#
_QUOTES = re.compile(r'"{3,99}')
_REGEX = re.compile(r"/(?![/*])(?:[^\\/\[\n]|\\[^\n]|\[(?:[^\]\\\n]|\\[^\n])*\])+/\w*")
_ELEMENT_START = re.compile(r"<(?:[A-Za-z_$][\w$.:-]*|(?=>))")
_GENERIC_ARROW = re.compile(r"\s{0,9}(?:,|extends\b)")
_TAG_NAME = re.compile(r"[\w$.:-]*")
_ATTRIBUTE = re.compile(r"[\w$:-]+")
_JSX_STOP = re.compile(r"[<{]")
_FORMAT = re.compile(r"[^{}\"'\n]{0,200}(?:\{[^{}\n]{0,200}\}[^{}\"'\n]{0,200}){0,9}(?=\})")
# What can come after the > of a type such as List<String>.
_AFTER_GENERIC = re.compile(r"\s{0,99}(?:[()\[\]{},;=.:?>&|]|[^\W\d]|$)")
_GENERIC_TEXT = frozenset(" \t\r\n,.?[]|&:'\"_$")
# After one of these words, a / starts a regular expression and < an element.
_BEFORE_VALUE = frozenset(
    "return typeof case in of delete void throw new do else instanceof await yield "
    "default extends".split()
)
_LONGEST_GENERIC = 300
_LONGEST_REGEX = 2000


class _Open:
    """A group that is not closed yet."""

    __slots__ = ("value", "start", "is_first", "parts", "indent", "quote", "opener",
                 "is_raw", "is_long", "is_doubled", "is_template_code", "elements", "in_tag",
                 "is_closing_tag")

    def __init__(self, value: str, start: int = 0, is_first: bool = False) -> None:
        self.value = value
        self.start = start
        self.is_first = is_first
        self.parts: list[Token] = []
        self.indent: int | None = None  # of a Python block
        self.quote = ""  # what ends the string
        self.opener = ""  # what starts a value in the string
        self.is_raw = False  # a backslash means nothing
        self.is_long = False  # it can contain line breaks
        self.is_doubled = False  # a doubled quote stands for one
        self.is_template_code = False
        self.elements = 0  # JSX elements that are still open
        self.in_tag = False
        self.is_closing_tag = False


def read(text: str, syntax: Syntax) -> list[Token]:
    """Return the tokens. Raises TooDeep for hostile nesting."""
    return _Lexer(text, syntax).read()


class _Lexer:
    def __init__(self, text: str, syntax: Syntax) -> None:
        self.text = text
        self.end = len(text)
        self.syntax = syntax
        self.root = _Open("{")
        if syntax.has_indentation:
            self.root.indent = 0
        self.stack = [self.root]
        self.is_first = True

    def read(self) -> list[Token]:
        position = 0
        while position < self.end:
            top = self.stack[-1]
            if top.value == TEMPLATE:
                position = self._template(position, top)
            elif top.value == ELEMENT:
                position = self._element(position, top)
            else:
                position = self._code(position, top)
        while len(self.stack) > 1:
            self._close()
        return self.root.parts

    # Groups

    def _add(self, kind: str, value: str, start: int) -> None:
        is_first = self._take_first(start)  # this can change the stack
        self.stack[-1].parts.append(Token(kind, value, start, is_first))

    def _take_first(self, start: int) -> bool:
        """Whether this token starts a line. Also opens and closes Python blocks."""
        is_first, self.is_first = self.is_first, False
        if is_first and self.stack[-1].indent is not None:
            line = self.text.rfind("\n", 0, start) + 1
            indent = len(self.text[line:start].expandtabs(8))
            while indent < self.stack[-1].indent:
                self._close()
            if indent > self.stack[-1].indent:
                block = _Open("{", start)
                block.indent = indent
                self._push(block)
        return is_first

    def _open(self, value: str, start: int) -> _Open:
        opened = _Open(value, start, self._take_first(start))
        self._push(opened)
        return opened

    def _push(self, opened: _Open) -> None:
        if len(self.stack) >= MAX_NESTING:
            raise TooDeep
        self.stack.append(opened)

    def _close(self) -> None:
        closed = self.stack.pop()
        self.stack[-1].parts.append(
            Token(GROUP, closed.value, closed.start, closed.is_first, closed.parts)
        )

    def _close_bracket(self, symbol: str) -> None:
        """Close a bracket, along with any inside it that were left open."""
        opening = _CLOSING[symbol]
        for depth in range(len(self.stack) - 1, 0, -1):
            opened = self.stack[depth]
            if opened.value in (TEMPLATE, ELEMENT) or opened.indent is not None:
                return  # a bracket inside a string never closes one outside it
            if opened.value == opening:
                while len(self.stack) > depth:
                    self._close()
                return

    # Code

    def _code(self, position: int, top: _Open) -> int:
        text, syntax = self.text, self.syntax
        character = text[position]
        if character.isalpha() or character == "_":  # the most common case first
            found = _NAME.match(text, position)
            after = found.end()
            if syntax.prefixes and text[after : after + 1] in ("'", '"') and (
                after - position < 4 and set(found.group()) <= set(syntax.prefixes)
            ):
                return self._string(position, after, found.group().lower())
            self._add(NAME, found.group(), position)
            return after
        if character == "\n":
            if not syntax.has_indentation or top.indent is not None:
                self.is_first = True
            return position + 1
        if found := _SPACE.match(text, position):
            return found.end()
        if text.startswith(syntax.comment, position) or (
            character == "#" and (
                syntax.has_preprocessor and self.is_first
                or position == 0 and text.startswith("#!")
            )
        ):
            line_end = text.find("\n", position)
            return self.end if line_end < 0 else line_end
        if syntax.comment == "//" and text.startswith("/*", position):
            closed = text.find("*/", position + 2)
            return self.end if closed < 0 else closed + 2
        if character == "\\":
            # Python continues the line after this.
            return position + (3 if text.startswith("\r\n", position + 1) else 2)
        if character in syntax.quotes:
            return self._string(position, position, "")
        if syntax.has_preprocessor and (found := _PREFIXED.match(text, position)):
            return self._string(position, found.end(), found.group())
        if top.is_template_code and character in ":!" and not text.startswith("!=", position):
            # The format of a value in a string, as in {price:.2f} or {name!r}.
            found = _FORMAT.match(text, position)
            if found:
                return found.end()
        if character == "@" and syntax.has_preprocessor:
            return position + 1  # C# allows @class as a name
        if found := _NAME.match(text, position):
            self._add(NAME, found.group(), position)
            return found.end()
        if found := _NUMBER.match(text, position):
            self._add(NUMBER, found.group(), position)
            return found.end()
        if character in "([{":
            self._open(character, position)
            return position + 1
        if character in ")]}":
            self._close_bracket(character)
            return position + 1
        if character == "<":
            if syntax.has_generics and (after := self._generic(position)):
                return after
            if syntax.has_jsx and self._expects_value(top):
                found = _ELEMENT_START.match(text, position)
                if found and not _GENERIC_ARROW.match(text, found.end()):
                    element = self._open(ELEMENT, position)
                    self._start_tag(element, position)
                    return found.end()
        elif character == "/" and syntax.has_regex and self._expects_value(top):
            if found := _REGEX.match(text, position, position + _LONGEST_REGEX):
                self._add(NUMBER, "/", position)  # any harmless value
                return found.end()
        symbol = _SYMBOL.match(text, position).group()
        self._add(SYMBOL, symbol, position)
        return position + len(symbol)

    def _expects_value(self, top: _Open) -> bool:
        if not top.parts:
            return True
        last = top.parts[-1]
        if last.kind == NAME:
            return last.value in _BEFORE_VALUE
        if last.kind == GROUP:
            return last.value == "{"
        return last.kind == SYMBOL and last.value not in ("++", "--")

    def _generic(self, position: int) -> int | None:
        """Skip the types in a name such as List<String>."""
        text = self.text
        before = text[position - 1 : position]
        if not (before.isalnum() or before in ("_", "$", ".")):
            return None
        depth = 0
        for index in range(position, min(self.end, position + _LONGEST_GENERIC)):
            character = text[index]
            if character == "<":
                depth += 1
            elif character == ">":
                depth -= 1
                if depth == 0:
                    after = index + 1
                    return after if _AFTER_GENERIC.match(text, after) else None
            elif not (character.isalnum() or character in _GENERIC_TEXT):
                return None
            elif character in "&|" and text[index + 1 : index + 2] == character:
                return None
        return None

    # Strings

    def _string(self, start: int, quote_at: int, prefix: str) -> int:
        """Read a string, or open a group if it can contain values."""
        text, syntax = self.text, self.syntax
        quote = text[quote_at]
        is_long = quote == "`"
        is_raw = is_long and not syntax.has_regex  # `...` in Go
        is_doubled = False
        opener = "${" if quote == "`" and syntax.has_regex else ""
        if syntax.triple_quotes and text.startswith(quote * 3, quote_at) and (
            quote == '"' or syntax.has_indentation
        ) and "@" not in prefix:  # in C#, @"""a""" is the text "a"
            is_long = True
            quote *= 3
            if syntax.has_preprocessor:  # C# allows even more quotes
                quote = _QUOTES.match(text, quote_at).group()
                is_raw = True
        if syntax.has_indentation:
            # Even in r"..." a quote after a backslash does not end the string.
            opener = "{" if "f" in prefix else ""
        elif prefix:
            opener = "{" * prefix.count("$")
            if "@" in prefix:
                is_raw = is_doubled = is_long = True
        position = quote_at + len(quote)
        if opener:
            template = self._open(TEMPLATE, start)
            template.quote, template.opener = quote, opener
            template.is_raw, template.is_doubled = is_raw, is_doubled
            template.is_long = is_long
            return position
        closed, after = self._string_end(position, quote, is_long, is_raw, is_doubled)
        self._add(STRING, text[position:closed], start)
        return after

    def _string_end(
        self, position: int, quote: str, is_long: bool, is_raw: bool, is_doubled: bool
    ) -> tuple[int, int]:
        """Return where the text ends, and where the code goes on."""
        text = self.text
        stops = _stops(quote[0], is_long, is_raw)
        while found := stops.search(text, position):
            position = found.start()
            if found.group() == "\\":
                position += 2
            elif found.group() == "\n":
                return position, position
            elif is_doubled and text.startswith(quote * 2, position):
                position += 2
            elif text.startswith(quote, position):
                return position, position + len(quote)
            else:
                position += 1
        return self.end, self.end

    def _template(self, position: int, top: _Open) -> int:
        """Read the next part of a string that can contain values."""
        text = self.text
        if text.startswith(top.quote, position):
            if top.is_doubled and text.startswith(top.quote * 2, position):
                return position + 2
            self._close()
            return position + len(top.quote)
        character = text[position]
        if character == "\n" and not top.is_long:
            self._close()  # it was never closed
            return position
        if character == "\\" and not top.is_raw:
            return position + 2
        if text.startswith(top.opener, position):
            if top.opener == "{" and text.startswith("{{", position):
                return position + 2  # stands for one {
            code = self._open("{", position)
            code.is_template_code = top.opener != "${"
            return position + len(top.opener)
        stops = _template_stops(top.quote[0], top.opener[0])
        found = stops.search(text, position + 1)
        after = found.start() if found else self.end
        self._add(STRING, text[position:after], position)
        return after

    # JSX

    def _start_tag(self, element: _Open, position: int) -> None:
        name = _TAG_NAME.match(self.text, position + 1).group()
        element.parts.append(Token(TAG, name, position))
        element.elements += 1
        element.in_tag, element.is_closing_tag = True, False

    def _element(self, position: int, top: _Open) -> int:
        """Read the next part of a JSX element."""
        text = self.text
        if not top.in_tag:
            found = _JSX_STOP.search(text, position)
            if not found:
                return self.end
            position = found.start()
            if found.group() == "{":
                self._open("{", position)
                return position + 1
            if text.startswith("</", position):
                top.in_tag = top.is_closing_tag = True
                return _TAG_NAME.match(text, position + 2).end()
            if found := _ELEMENT_START.match(text, position):
                self._start_tag(top, position)
                return found.end()
            return position + 1
        character = text[position]
        if character.isspace():
            return position + 1
        if character == ">" or text.startswith("/>", position):
            top.in_tag = False
            if character == "/" or top.is_closing_tag:
                top.elements -= 1
            if top.elements <= 0:
                self._close()
            return position + (1 if character == ">" else 2)
        if text.startswith("/*", position):
            closed = text.find("*/", position + 2)
            return self.end if closed < 0 else closed + 2
        if text.startswith("//", position):
            line_end = text.find("\n", position)
            return self.end if line_end < 0 else line_end
        if character == "{":
            self._open("{", position)
            return position + 1
        if character in "\"'":
            closed, after = self._string_end(position + 1, character, True, True, False)
            top.parts.append(Token(STRING, text[position + 1 : closed], position))
            return after
        if found := _ATTRIBUTE.match(text, position):
            after = found.end()
            has_value = text.startswith("=", after)
            name = found.group() + "=" * has_value
            top.parts.append(Token(ATTRIBUTE, name, position))
            return after + has_value
        return position + 1


_STOPS: dict[tuple, re.Pattern[str]] = {}


def _stops(quote: str, is_long: bool, is_raw: bool) -> re.Pattern[str]:
    key = quote, is_long, is_raw
    if key not in _STOPS:
        backslash = "" if is_raw else r"\\"
        _STOPS[key] = re.compile(f"[{quote}{backslash}{'' if is_long else chr(10)}]")
    return _STOPS[key]


def _template_stops(quote: str, opener: str) -> re.Pattern[str]:
    key = quote, opener
    if key not in _STOPS:
        _STOPS[key] = re.compile(rf"[{quote}{re.escape(opener)}\\\n]")
    return _STOPS[key]
