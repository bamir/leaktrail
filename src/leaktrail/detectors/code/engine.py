"""Follow user input through code, and report where it becomes dangerous.

This is the part that is the same for every language except PHP, which has its
own older engine. The code is read once from start to end. Each value carries a
set of flags that say what it is still dangerous for. Request data starts with
all of them, and functions that make a value safe take some away. This stays
inside one function: calls to the project's own functions are not followed.

What the functions of a language do is described by a Spec. How its statements
look is described by a subclass of Reader.
"""

import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import NamedTuple, TypeVar

from leaktrail.detectors.code import lexer
from leaktrail.detectors.code.language import TooDeep
from leaktrail.detectors.code.lexer import (
    ATTRIBUTE, ELEMENT, GROUP, NAME, NUMBER, STRING, SYMBOL, TEMPLATE, Token,
)

# What a value is dangerous for.
SQL, HTML, SHELL, PATH, URL, REDIRECT, CODE = (1 << n for n in range(7))
REGEX = 1 << 17
QUERY = 1 << 18  # LDAP and XPath
DANGERS = SQL | HTML | SHELL | PATH | URL | REDIRECT | CODE | REGEX | QUERY
# Other facts about a value.
SURE = 1 << 7  # nothing seems to have checked it
RANDOM = 1 << 8  # made with a predictable random function
STRONG_RANDOM = 1 << 9  # also made with a safe random function
PASSWORD = 1 << 10  # comes from something named like a password
SQL_TEXT = 1 << 11  # contains the start of an SQL command
HTML_TEXT = 1 << 12  # contains an HTML tag
FIXED_HOST = 1 << 13  # starts with a complete host, so only the rest can vary
FIXED_PATH = 1 << 14  # starts with a path on the same site
LOCATION = 1 << 15  # starts with "redirect:", which Spring turns into a redirect
ESCAPED = 1 << 16  # escaped for HTML, which is not enough everywhere in a page
MAC = 1 << 19  # a signature that proves who sent a message
INPUT = DANGERS | SURE
FIXED = FIXED_HOST | FIXED_PATH
EITHER_RANDOM = RANDOM | STRONG_RANDOM
TEXTS = SQL_TEXT | HTML_TEXT
# Data that only the visitor's own browser sees, such as the address of the page.
BROWSER = HTML | REDIRECT | CODE | SURE

RECEIVER = -1  # as the argument of a Sink: what comes before the dot
ANY = -2  # any argument

DATABASE = re.compile(
    r"(?:^|[^a-zA-Z]|(?<=[a-z])(?=[A-Z]))"
    r"(?i:[a-z]{0,20}db|dbh|database|conn|connection|cursor|cur|sqlite\d?|pg|pool|knex|"
    r"sequelize|session|engine|tx|statement|stmt|template|manager|em|command|cmd)"
    r"(?:\(\))?$"
)
SHELLS = frozenset(
    "sh bash zsh cmd powershell pwsh /bin/sh /bin/bash /usr/bin/bash cmd.exe "
    "powershell.exe".split()
)
_PASSWORD_NAME = re.compile(r"(?i)(?:password|passwd|passphrase|pwd|(?:^|_)pass)\d?$")
_SECRET_NAME = re.compile(
    r"(?i)(?:token|secret|passw(?:or)?d|passphrase|pwd|nonce|salt|otp|csrf|"
    r"api_?key|session_?id|reset_?(?:code|key))\d?$"
)
_CLEANER_NAME = re.compile(r"(?i)(?:filter|escaper|sanitizer|purifier|encoder|cleaner)$")
_CHECK_NAME = re.compile(r"(?i)valid|allow|permit|verif|^_*(?:is|check|assert)_?safe")
_SQL_START = re.compile(
    r"(?i)[\s(]{0,50}(?:select|insert\s{1,9}(?:ignore\s{1,9})?into|update|"
    r"delete\s{1,9}from|replace\s{1,9}into|alter|drop|create|call|with|from)\s"
)
_HTML_TAG = re.compile(r"</?[a-zA-Z][a-zA-Z0-9]{0,20}[\s/>]")
_HOST_START = re.compile(r"(?i)https?://[^/?#%{\s]{1,253}[/?#]")
_PATH_START = re.compile(r"/[^/\\%{]|[\w.-]{1,99}[/?#]|[?#]")
# Text before a value that makes escaping useless: a link, a script, or an
# attribute without quotes.
_UNSAFE_CONTEXT = re.compile(
    r"(?i)(?:\b(?:href|src|action)\s{0,9}=\s{0,9}[\"']?|<script[^<>]{0,99}>[^<]{0,150}|"
    r"<[a-z][^<>\"']{0,99}\s[a-z-]{1,30}=)$"
)
_REDIRECT_PREFIX = re.compile(r"redirect:")
_PLAIN_TYPE = re.compile(r"(?i)(?:text|application|message)/(?!html|xhtml)[\w.+-]{1,40}")
_GETTER = re.compile(r"get[A-Z]|[Tt]o_?[Ss]tring")

ASSIGNMENTS = frozenset(
    "= := += -= *= /= %= &= |= ^= **= <<= >>= >>>= ??= &&= ||= //= @=".split()
)
_KEEPING = frozenset("+= ??= ||= &&=".split())
_COMPARISONS = frozenset("== != === !== < > <= >= & | ^ << >> >>> ~".split())
_ARITHMETIC = frozenset("- * / // ** @".split())
_ALTERNATIVES = frozenset(("||", "??", "or"))
_CONDITIONS = frozenset(("&&", "and", "?"))
_BEFORE_NAME = frozenset(
    "await yield return throw raise delete void go defer async ref out in params "
    "static final readonly const let var val public private protected internal "
    "lambda from switch stackalloc checked unchecked global nonlocal del".split()
)
_ARROWS = ("=>", "->")
_EQUALITY = frozenset("== != === !==".split())
_NOTHING = frozenset("null nil None undefined true false True False".split())
_COUNTS = frozenset("length size count Length Count len".split())
# Empty the value if it is cast to one of these.
NUMBERS = frozenset(
    "int long short byte float double decimal bool boolean uint ulong ushort number "
    "Integer Long Short Double Float Boolean BigDecimal BigInteger UUID Guid DateTime "
    "LocalDate LocalDateTime Instant int8 int16 int32 int64 uint8 uint16 uint32 uint64 "
    "float32 float64 date datetime Decimal".split()
)
_JSON = frozenset("dumps stringify Marshal Serialize SerializeObject".split())
# Functions that only write a signature in another way.
_SIGNATURE_TEXTS = frozenset(
    "b64encode hexdigest digest hex EncodeToString toString String string from".split()
)
_MAX_NAMES = 20
_MAX_TEXT = 200


class Value:
    """What is known about one value in the code."""

    __slots__ = ("flags", "text", "path", "word", "literal", "names", "texts", "keys",
                 "receiver", "accepts", "returns")

    def __init__(self, flags: int = 0) -> None:
        self.flags = flags
        self.text = ""  # as it is written, such as "self.request.args"
        self.path = ""  # what that stands for, such as "@request.args"
        self.word = ""  # the last name in it
        self.literal: str | None = None
        self.names: list[str] = []  # the variables that are in it
        self.texts: list[str] = []  # the fixed texts in a list
        self.keys: dict[str, Value] = {}  # of an object
        self.receiver = 0  # the flags of what comes before the last dot
        self.accepts = False  # a function that always returns true
        self.returns = ""  # what a function returns, as it is written


class Call(NamedTuple):
    value: Value  # what is called
    arguments: Sequence[Value]
    named: Mapping[str, Value]

    def argument(self, index: int, name: str = "") -> Value | None:
        if name in self.named:
            return self.named[name]
        return self.arguments[index] if index < len(self.arguments) else None

    def uses_shell(self) -> bool:
        """Whether one of the arguments is the name of a shell."""
        return any(
            (text or "").lower() in SHELLS
            for argument in self.arguments
            for text in (argument.literal, *argument.texts)
        )


class Sink(NamedTuple):
    """A place where some values are dangerous.

    The path is that of a function. "File.Open" also matches "System.IO.File.Open",
    "=open" matches only that name, and "*.execute" matches any object.
    """

    path: str
    danger: int
    rule: str
    argument: int = 0
    name: str = ""  # of the argument, where it can be given by name
    # Returns None if it only might be a problem, and False if it is not one.
    when: Callable[[Call], bool | None] | None = None


class Risk(NamedTuple):
    """A call that is a problem whatever is in the values. The path is as in a Sink."""

    path: str
    rule: str
    # Returns None if it only might be a problem, and False if it is not one.
    when: Callable[[Call], bool | None] | None = None


class Setting(NamedTuple):
    """An option that is dangerous with some values."""

    rule: str
    values: tuple[str, ...]  # in lower case. "accepts" is a function that returns true
    is_sure: bool = True
    path: str = ""  # only for calls of functions whose path contains this


_Entry = TypeVar("_Entry", Sink, Risk)


def by_word(entries: Iterable[_Entry]) -> dict[str, list[_Entry]]:
    index: dict[str, list[_Entry]] = {}
    for entry in entries:
        index.setdefault(re.split(r"[.=* ]", entry.path)[-1], []).append(entry)
    return index


def allows_origin(call: Call) -> bool:
    """Whether this lets the site that sent the request read the response."""
    name = call.arguments[0].literal if call.arguments else None
    value = call.argument(1)
    return value is not None and bool(value.flags & SURE) and (
        (name or "").lower() == "access-control-allow-origin")


def may_be(call: Call) -> None:
    """For a Risk or Sink that is never certain."""


def gets(*texts: str, argument: int = 0) -> Callable[[Call], bool]:
    """Whether an argument is one of these texts or names, in lower case."""

    def check(call: Call) -> bool:
        value = call.argument(argument)
        if value is None:
            return False
        shown = value.literal if value.literal is not None else value.text
        return shown.lower() in texts

    return check


def is_query(call: Call) -> bool:
    """Many functions are called execute or query, so look for SQL or a database."""
    return any(value.flags & SQL_TEXT for value in call.arguments[:3]) or bool(
        DATABASE.search(call.value.text.rpartition(".")[0])
        or DATABASE.search(call.value.path.rpartition(".")[0])
    )


def words(text: str) -> frozenset[str]:
    return frozenset(text.split())


@dataclass(frozen=True)
class Spec:
    """What the functions and names of a language mean."""

    prefix: str  # of the rule ids
    # Names that are normally used for a request, and what they stand for.
    names: Mapping[str, str] = field(default_factory=dict)
    # The same for the types of variables.
    types: Mapping[str, str] = field(default_factory=dict)
    # Paths that mean the same as another one.
    aliases: Mapping[str, str] = field(default_factory=dict)
    sources: Mapping[str, int] = field(default_factory=dict)
    sinks: Mapping[str, list[Sink]] = field(default_factory=dict)
    # The same for values that are assigned, or given as an option.
    assigned: Mapping[str, list[Sink]] = field(default_factory=dict)
    # Names that are a problem wherever they are used, and the rule for each.
    risky_names: Mapping[str, str] = field(default_factory=dict)
    # The same for names that are only a problem in some places.
    suspect_names: Mapping[str, str] = field(default_factory=dict)
    risks: Mapping[str, list[Risk]] = field(default_factory=dict)
    settings: Mapping[str, Setting] = field(default_factory=dict)
    # Functions whose result still contains their input.
    passing: frozenset[str] = frozenset()
    keeps_start: frozenset[str] = frozenset()
    # Often used to clean a value, but not always enough.
    cleaning: frozenset[str] = frozenset()
    # What a function makes its input safe for.
    escaping: Mapping[str, int] = field(default_factory=dict)
    # A value passed to one of these was probably checked, so be less certain.
    checking: frozenset[str] = frozenset()
    # Methods that add their input to the object.
    adding: frozenset[str] = frozenset()
    random: Mapping[str, int] = field(default_factory=dict)  # by the start of a path
    signing: tuple[str, ...] = ()  # paths of functions that make a signature


class Scope:
    """The variables of one function."""

    def __init__(self, parent: "Scope | None" = None, name: str = "") -> None:
        self.parent = parent
        self.name = name
        self.values: dict[str, tuple[int, str, int]] = {}  # flags, path, position
        self.checked: set[str] = set()
        self.returns_html = False  # what it returns becomes a page
        self.is_plain = False  # the response is not HTML

    def get(self, name: str) -> tuple[int, str, int] | None:
        scope: Scope | None = self
        while scope is not None:
            if (known := scope.values.get(name)) is not None:
                return known
            scope = scope.parent
        return None

    def is_checked(self, name: str) -> bool:
        scope: Scope | None = self
        while scope is not None:
            if name in scope.checked:
                return True
            scope = scope.parent
        return False


def split(tokens: Sequence[Token], *symbols: str) -> Iterator[list[Token]]:
    """Split at these symbols, and leave out empty parts."""
    part: list[Token] = []
    for token in tokens:
        if token.kind == SYMBOL and token.value in symbols:
            if part:
                yield part
            part = []
        else:
            part.append(token)
    if part:
        yield part


def find_symbol(tokens: Sequence[Token], *symbols: str) -> int:
    """The index of the first of these symbols, or -1."""
    for index, token in enumerate(tokens):
        if token.kind == SYMBOL and token.value in symbols:
            return index
    return -1


class Reader:
    """Reads expressions. Subclasses add the statements of a language."""

    spec: Spec
    syntax: lexer.Syntax
    keyword_symbol = ""  # between the name and the value of an argument
    has_new = True  # new Name() makes an object
    is_typed_first = False  # String name, instead of name: string

    def __init__(self, path: str = "") -> None:
        self.found: list[tuple[int, str, bool]] = []
        self.scope = Scope()
        self.blocks = [0]  # where each open block starts
        # What each block replaced. It comes back when the block ends, because
        # the block may be skipped.
        self.replaced: list[dict[tuple[Scope, str], tuple[int, str, int, bool]]] = [{}]
        self.depth = 0

    def find(self, text: str) -> list[tuple[int, str, bool]]:
        """Return (position, rule id, whether it is certain) for each problem."""
        self.block(lexer.read(text, self.syntax))
        return self.found

    # Statements

    def block(self, tokens: Sequence[Token]) -> None:
        index = 0
        while index < len(tokens):
            index = max(index + 1, self.statement(tokens, index))

    def statement(self, tokens: Sequence[Token], index: int) -> int:
        """Read one statement, and return where the next one starts."""
        raise NotImplementedError

    def _begin(self, start: int) -> None:
        self.blocks.append(start)
        self.replaced.append({})

    def _end(self) -> None:
        self.blocks.pop()
        for (scope, name), (flags, path, start, was_checked) in self.replaced.pop().items():
            new = scope.values.get(name)
            if new is not None:
                flags = _either(flags, new[0])
                path = new[1] or path
            scope.values[name] = (flags, path, start)
            if was_checked:
                scope.checked.add(name)

    def nested(self, group: Token) -> None:
        """Read a block that may not run, such as that of an if."""
        self._begin(group.start)
        self.block(group.parts)
        self._end()

    def optional(self, tokens: Sequence[Token], index: int) -> int:
        """Read one statement that may not run, such as that of an if without braces."""
        if index >= len(tokens) or tokens[index].is_group("{"):
            return index
        self._enter()
        self._begin(tokens[index].start)
        end = max(index + 1, self.statement(tokens, index))
        self._end()
        self.depth -= 1
        return end

    def body(self, tokens: Sequence[Token], start: int, scope: Scope) -> None:
        """Read the body of a function or class with its own variables."""
        self._enter()
        outer, self.scope = self.scope, scope
        self._begin(start)
        self.block(tokens)
        self._end()
        self.scope = outer
        self.depth -= 1

    def returned(self, value: Value, start: int) -> None:
        """Check what a function returns."""
        if _is_weak_secret(self.scope.name, value.flags):
            self.report("weak-random", start, 0)
        if value.flags & LOCATION and not value.flags & FIXED:
            self.check(REDIRECT, "open-redirect", start, value.flags)
        elif self.scope.returns_html and value.flags & HTML_TEXT and not self.scope.is_plain:
            self.check(HTML, "xss", start, value.flags)

    # Assignments

    def assignment(self, tokens: Sequence[Token]) -> Value:
        """Read an expression that can start with name = ..."""
        at = -1
        for index, token in enumerate(tokens):
            if token.kind == SYMBOL:
                if token.value in ASSIGNMENTS:
                    at = index
                    break
                if token.value in _ARROWS:
                    break
        if at < 0:
            return self.expression(tokens)
        self._enter()
        value = self.assignment(tokens[at + 1 :])
        self.depth -= 1
        self.assign(tokens[:at], value, tokens[at].value)
        return value

    def assign(self, target: Sequence[Token], value: Value, symbol: str) -> None:
        """Give a value to whatever is written before the = sign."""
        type_name = ""
        if not self.is_typed_first and (colon := find_symbol(target, ":", "?:")) > 0:
            type_name = next((t.value for t in target[colon:] if t.kind == NAME), "")
            target = target[:colon]
        if not target:
            return
        if target[-1].is_group("{", "[") and self._is_pattern(target):
            self.unpack(target[-1], value)
            return
        first = self._last_operand(target)
        if self.is_typed_first and first and target[first - 1].kind == NAME:
            type_name = target[first - 1].value
        place = self.expression(target[first:])
        if not place.text:
            return
        start = target[first].start
        self.option(place.word, place.path or place.text, value, start)
        flags = value.flags
        if symbol not in ("=", ":=") and symbol not in _KEEPING:
            flags &= EITHER_RANDOM
        is_item = target[-1].is_group("[") and place.word == "[]"
        path = value.path
        if type_name in self.spec.types and not path.startswith("new "):
            path = self.spec.types[type_name]
        name = place.text.removesuffix("[]") if is_item else place.text
        self.bind(name, flags, path, start, symbol in _KEEPING or is_item)

    @staticmethod
    def _is_pattern(target: Sequence[Token]) -> bool:
        """Whether this takes a value apart, as in const {a, b} = c."""
        return len(target) == 1 or (
            target[-2].kind == NAME and target[-2].value in ("const", "let", "var")
        )

    @staticmethod
    def _last_operand(tokens: Sequence[Token]) -> int:
        """Where the last value starts, so that types before it are left out."""
        index = len(tokens) - 1
        while index > 0:
            token = tokens[index]
            if token.is_group("[", "("):
                index -= 1
            elif token.kind == NAME and tokens[index - 1].is_symbol(".", "->", "?."):
                index -= 2
            else:
                break
        return max(index, 0)

    def unpack(self, pattern: Token, value: Value) -> None:
        """Assign the parts of a value, as in {a, b: c} = value."""
        for part in split(pattern.parts, ","):
            part = [token for token in part if not token.is_symbol("...")]
            if not part:
                continue
            key = part[0].value if part[0].kind in (NAME, STRING) else ""
            colon = find_symbol(part, ":")
            if (equals := find_symbol(part, "=")) >= 0:
                part = part[:equals]
            target = part[colon + 1 :] if 0 <= colon < len(part) else part[:1]
            if not target:
                continue
            item = self.member(value, key) if pattern.value == "{" and key else value
            if target[0].is_group("{", "["):
                self._enter()
                self.unpack(target[0], item)
                self.depth -= 1
            elif target[0].kind == NAME:
                path = item.path if pattern.value == "{" else ""
                self.bind(target[0].value, item.flags, path, target[0].start)

    def bind(
        self, name: str, flags: int, path: str, start: int, is_kept: bool = False
    ) -> None:
        """Remember the value of a variable."""
        if len(name) > _MAX_TEXT or name == "_":
            return
        if _is_weak_secret(name, flags):
            self.report("weak-random", start, 0)
        flags &= ~(PASSWORD | LOCATION)
        known = self.scope.values.get(name)
        if known is not None and is_kept:
            flags, path, start = _either(known[0], flags), path or known[1], known[2]
        else:
            if known is not None and known[2] < self.blocks[-1]:
                self.replaced[-1].setdefault(
                    (self.scope, name), (*known, name in self.scope.checked))
            self.scope.checked.discard(name)
        self.scope.values[name] = (flags, path, start)

    # Expressions

    def _enter(self) -> None:
        self.depth += 1
        if self.depth > lexer.MAX_NESTING:
            raise TooDeep

    def expression(self, tokens: Sequence[Token]) -> Value:
        """Read a whole expression without commas or assignments."""
        self._enter()
        try:
            return self._expression(tokens)
        finally:
            self.depth -= 1

    def _expression(self, tokens: Sequence[Token]) -> Value:
        done = 0  # the flags of the alternatives before this one
        flags = 0  # of this alternative
        names: list[str] = []
        only: Value | None = None  # set while there is just one value
        count = 0
        started = compared = False
        previous: Value | None = None  # can still be dropped by the next operator
        keep = -1  # what survives of the next value
        path = ""
        before: str | None = None  # the text in front of the next value
        index = 0
        compared_to: int | None = None  # the flags of what stands before ==

        def flush() -> None:
            nonlocal flags, previous, started, before
            if previous is None:
                return
            added = _in_context(previous.flags, before)
            before = previous.literal
            if started:
                added &= ~(FIXED | LOCATION)
            flags |= added
            if len(names) < _MAX_NAMES:
                names.extend(previous.names[: _MAX_NAMES - len(names)])
            previous, started = None, True

        while index < len(tokens):
            token = tokens[index]
            word = token.value if token.kind in (SYMBOL, NAME) else ""
            if token.kind == SYMBOL or self.is_operator(token):
                if token.kind == SYMBOL and word in ("(", ")"):
                    index += 1
                    continue
                if self.is_arrow(tokens, index):
                    value, index = self.arrow(tokens, index)
                    count, only, previous = count + 1, value, value
                    continue
                index += 1
                if word in _ALTERNATIVES or word == ":":
                    flush()
                    done |= _settle(0 if compared else flags)
                    flags, started, compared, keep = 0, False, False, -1
                    count += 1
                elif word in _CONDITIONS:
                    # Everything so far was only the condition.
                    flush()
                    flags, started, compared, keep = 0, False, False, -1
                    count += 1
                elif word == "if":  # value if condition else other
                    flush()
                    done |= _settle(0 if compared else flags)
                    flags, started, compared, keep = 0, False, True, -1
                    count += 1
                elif word == "else":
                    flush()
                    flags, started, compared, keep = 0, False, False, -1
                elif word in ("in", "not", "is", "instanceof", "!") or (
                    word in _COMPARISONS and (previous or word == "~")
                ):
                    left = flags | (previous.flags if previous else 0)
                    # A fixed text such as "" only asks whether there is a signature.
                    is_fixed = previous is not None and not left & MAC and (
                        previous.literal is not None or previous.text in _NOTHING)
                    flush()
                    if word == "in":
                        self.scope.checked.update(names)
                    elif word in _EQUALITY:
                        self._compared(tokens, index)
                        compared_to = None if is_fixed else left
                    compared = True
                    count += 1
                elif word in _ARITHMETIC and not (word == "/" and self.keeps_division()):
                    if previous:
                        if word in ("*", "@") or previous.flags & ~EITHER_RANDOM:
                            previous = _reduced(previous, EITHER_RANDOM)
                        flush()
                        keep = EITHER_RANDOM
                        count += 1
                    elif word == "-":
                        keep = EITHER_RANDOM
                elif word == "typeof":
                    keep = 0
                elif word in ("as", "satisfies"):
                    index = self._skip_type(tokens, index)
                elif word == "+" and previous is None and not started:
                    keep = self.unary_plus()
                elif word in ("+", "%", "/"):
                    if word == "/" and previous:  # Path(a) / b is still a path
                        path = previous.path
                    count += 1
                continue
            value, index = self.operand(tokens, index)
            flush()
            if compared_to is not None:
                # The same for a fixed text here. Two signatures made here are safe to compare.
                if (compared_to ^ value.flags) & MAC and value.literal is None and (
                    value.text not in _NOTHING
                ):
                    other = value.flags if compared_to & MAC else compared_to
                    self.report("unsafe-compare", token.start, other)
                compared_to = None
            if keep != -1:
                value = _reduced(value, keep)
                keep = -1
            previous = value
            count += 1
            only = value
        flush()
        if count == 1 and only is not None and not compared:
            return only
        result = Value(done | (flags & EITHER_RANDOM if compared else flags))
        if done:
            result.flags &= ~(FIXED | LOCATION)
        result.names = names
        result.path = path
        return result

    def is_operator(self, token: Token) -> bool:
        return False

    def keeps_division(self) -> bool:
        return False

    def unary_plus(self) -> int:
        return -1

    @staticmethod
    def _skip_type(tokens: Sequence[Token], index: int) -> int:
        while index < len(tokens) and (
            tokens[index].kind in (NAME, GROUP) or tokens[index].is_symbol(".", "|")
        ):
            index += 1
        return index

    # Functions inside expressions

    def is_arrow(self, tokens: Sequence[Token], index: int) -> bool:
        return tokens[index].is_symbol(*_ARROWS)

    def arrow(self, tokens: Sequence[Token], index: int) -> tuple[Value, int]:
        """Read the body after => or ->, when the parameters were not recognized."""
        return self.function_value(None, tokens, index + 1)

    def function_value(
        self, parameters: Token | None, tokens: Sequence[Token], index: int,
        returns_html: bool = False,
    ) -> tuple[Value, int]:
        """Read a function that is a value. Its body starts at index."""
        scope = Scope(self.scope)
        scope.returns_html = returns_html
        self.parameters(parameters, scope, self.is_handler)
        is_handler, self.is_handler = self.is_handler, False
        result = Value()
        if index < len(tokens) and tokens[index].is_group("{"):
            content = [t for t in tokens[index].parts if not t.is_symbol(";")]
            result.accepts = len(content) == 2 and content[0].value == "return" and (
                content[1].value == "true")
            self.body(tokens[index].parts, tokens[index].start, scope)
            index += 1
        else:
            content = tokens[index:]
            result.accepts = len(content) == 1 and content[0].value.lower() == "true"
            outer, self.scope = self.scope, scope
            if content:
                value = self.assignment(content)
                result.returns = value.text
                self.returned(value, content[0].start)
            self.scope = outer
            index = len(tokens)
        self.is_handler = is_handler
        return result, index

    def _compared(self, tokens: Sequence[Token], index: int) -> None:
        """Remember that variables were compared with something, unless it is empty."""
        around = [*tokens[max(0, index - 2) : index - 1], *tokens[index : index + 1]]
        if len(around) == 2 and all(
            token.kind == STRING and token.value
            or token.kind == NAME and token.value not in _NOTHING for token in around
        ):
            self.scope.checked.update(t.value for t in around if t.kind == NAME)

    is_handler = False  # reading the arguments of something that handles requests

    def parameters(self, group: Token | None, scope: Scope, is_input: bool) -> None:
        """Remember what the parameters of a function hold."""

    # Values

    def operand(self, tokens: Sequence[Token], index: int) -> tuple[Value, int]:
        """Read one value with everything after it, such as a.b["c"](d)."""
        token = tokens[index]
        value, index = self.primary(tokens, index)
        while index < len(tokens):
            after = tokens[index]
            following = tokens[index + 1] if index + 1 < len(tokens) else None
            if after.is_symbol(".", "?.", "->", "::") and following:
                if after.value == "->" and self.is_arrow(tokens, index):
                    break
                if following.kind == NAME:
                    value = self.member(value, following.value)
                    self._risky_name(following)
                    index += 2
                elif following.is_group("("):  # value.(string) in Go
                    if after.value == ".":
                        if any(part.value in NUMBERS for part in following.parts):
                            value = Value()
                        index += 1
                    index += 1
                else:
                    index += 1
            elif after.is_symbol("!") and (
                following is None or following.is_symbol(".", ",", ")", "?.", "=")
                or following.is_group("[")
            ):
                index += 1  # says that the value is not null
            elif after.is_symbol("++", "--"):
                index += 1
            elif after.is_group("("):
                value = self.call(value, after, token.start)
                index += 1
            elif after.is_group("["):
                value = self.item(value, after)
                index += 1
            elif after.is_group(TEMPLATE) and value.text and self.syntax.has_regex:
                self.template(after)  # sql`...`, which handles the values itself
                value = self.tagged(value, after)
                index += 1
            elif after.is_group("{") and self.has_initializer(value):
                value = self.fill(value, after)
                index += 1
            else:
                break
        return value, index

    def tagged(self, value: Value, template: Token) -> Value:
        return Value()

    def has_initializer(self, value: Value) -> bool:
        """Whether { after this value fills a new object."""
        return value.path.startswith("new ")

    def fill(self, value: Value, group: Token) -> Value:
        """Read what a new object is filled with."""
        filled = self.entries(group)
        filled.path, filled.names = value.path, [*value.names, *filled.names]
        filled.flags |= value.flags
        return filled

    def primary(self, tokens: Sequence[Token], index: int) -> tuple[Value, int]:
        token = tokens[index]
        if token.kind == NAME:
            if token.value == "new" and self.has_new:
                return self.new(tokens, index + 1)
            if token.value in _BEFORE_NAME and index + 1 < len(tokens) and (
                tokens[index + 1].kind != SYMBOL
            ):
                return Value(), index + 1
            self._risky_name(token)
            return self.name(token.value), index + 1
        if token.kind == STRING:
            value = self.text(token.value)
            index += 1
            while index < len(tokens) and tokens[index].kind == STRING:
                value.literal += tokens[index].value  # "a" "b" in Python
                index += 1
            return value, index
        if token.kind == GROUP:
            if token.value == "(":
                return self.parentheses(tokens, index)
            if token.value == "[":
                return self.items(token), index + 1
            if token.value == "{":
                return self.entries(token), index + 1
            if token.value == TEMPLATE:
                return self.template(token), index + 1
            if token.value == ELEMENT:
                self.element(token)
                return Value(), index + 1
        value = Value()
        if token.kind == NUMBER:
            value.literal = token.value
        return value, index + 1

    def _risky_name(self, token: Token) -> None:
        if (rule := self.spec.risky_names.get(token.value)) is not None:
            self.report(rule, token.start, SURE)
        elif (rule := self.spec.suspect_names.get(token.value)) is not None:
            self.report(rule, token.start, 0)

    def name(self, name: str) -> Value:
        value = Value()
        value.text = value.word = name
        known = self.scope.get(name)
        if known is not None:
            value.flags = known[0]
            value.path = known[1] or name
        else:
            value.path = self.spec.names.get(name, name)
            value.flags = self.spec.sources.get(value.path, 0)
        return self._reference(value)

    def _reference(self, value: Value) -> Value:
        """Finish a value that is a variable or part of one."""
        if value.flags & SURE and self.scope.is_checked(value.text):
            value.flags &= ~SURE
        if _PASSWORD_NAME.search(value.word):
            value.flags |= PASSWORD
        value.names = [value.text]
        return value

    def member(self, value: Value, name: str) -> Value:
        """Read the name after a dot."""
        part = Value()
        part.word = name
        part.text = f"{value.text}.{name}"[-_MAX_TEXT:]
        path = f"{value.path or value.text}.{name}"[-_MAX_TEXT:]
        part.path = self.spec.aliases.get(path, path)
        part.receiver = value.flags
        known = self.scope.get(part.text)
        if known is not None:
            part.flags, part.path = known[0], known[1] or part.path
        elif name not in _COUNTS:
            part.flags = value.flags & ~(PASSWORD | TEXTS | FIXED | LOCATION)
            part.flags |= self.spec.sources.get(part.path, 0)
        names = value.names
        part = self._reference(part)
        part.names = [*names[:3], part.text]
        return part

    def item(self, value: Value, group: Token) -> Value:
        """Read value[key]. The key chooses a value, but is not part of it."""
        parts = group.parts
        if len(parts) == 1 and parts[0].kind == STRING:
            return self.member(value, parts[0].value[:99])
        key = Value()
        for part in split(parts, ",", ":"):
            key = self.expression(part)
        result = Value(value.flags & ~(FIXED | LOCATION) | key.flags & EITHER_RANDOM)
        result.word = "[]"
        result.text = f"{value.text}[]"[-_MAX_TEXT:] if value.text else ""
        result.path = value.path
        result.names = value.names
        return result

    def text(self, text: str) -> Value:
        value = Value(_text_flags(text))
        value.literal = text
        return value

    def template(self, group: Token) -> Value:
        """Read a string with values in it."""
        value = Value()
        is_start = True
        before = ""
        for part in group.parts:
            if part.kind == STRING:
                flags = _text_flags(part.value)
                before = part.value
            else:
                inner = self.expression(part.parts)
                flags = _in_context(inner.flags, before)
                value.names.extend(inner.names[: _MAX_NAMES - len(value.names)])
            value.flags |= flags if is_start else flags & ~(FIXED | LOCATION)
            is_start = False
        return value

    def parentheses(self, tokens: Sequence[Token], index: int) -> tuple[Value, int]:
        group = tokens[index]
        parts = self.parts(group)
        if len(parts) == 1:
            after = tokens[index + 1] if index + 1 < len(tokens) else None
            is_cast = self.is_typed_first and after is not None and (
                after.kind in (NAME, STRING, NUMBER) or after.is_group("(", TEMPLATE)
            ) and all(token.kind == NAME or token.is_symbol(".") for token in parts[0])
            if is_cast and not self.is_operator(after):
                self._enter()
                value, index = self.operand(tokens, index + 1)
                self.depth -= 1
                return (Value() if parts[0][-1].value in NUMBERS else value), index
            return self.assignment(parts[0]), index + 1
        return self._all(parts), index + 1

    def _all(self, parts: Iterable[Sequence[Token]]) -> Value:
        result = Value()
        for part in parts:
            value = self.assignment(part)
            result.flags |= value.flags & ~(FIXED | LOCATION)
            result.names.extend(value.names[: _MAX_NAMES - len(result.names)])
            if value.literal is not None and len(result.texts) < 5:
                result.texts.append(value.literal)
        return result

    def parts(self, group: Token, *symbols: str) -> list[list[Token]]:
        """What is between the commas in brackets."""
        return list(split(group.parts, *(symbols or (",",))))

    def items(self, group: Token) -> Value:
        return self._all(self.parts(group))

    def entries(self, group: Token) -> Value:
        """Read {key: value, ...}."""
        result = Value()
        for part in self.parts(group, ",", ";"):
            separator = 1 if len(part) > 1 and part[1].is_symbol(":", "=") else (
                find_symbol(part, ":") if part[0].kind != NAME else -1)
            if separator > 0:
                key = part[0]
                word = key.value if key.kind in (NAME, STRING) else ""
                if key.kind == GROUP:
                    self.expression(part[:separator])
                value = self.assignment(part[separator + 1 :])
                self.option(word, word, value, key.start)
                if len(result.keys) < _MAX_NAMES:
                    result.keys[word] = value
            else:
                value = self.entry(part)
                if len(part) == 1 and part[0].kind == NAME and len(result.keys) < _MAX_NAMES:
                    result.keys[part[0].value] = value  # {name} is short for {name: name}
            result.flags |= value.flags & ~(FIXED | LOCATION)
            result.names.extend(value.names[: _MAX_NAMES - len(result.names)])
            if value.literal is not None and len(result.texts) < 5:
                result.texts.append(value.literal)
        return result

    def entry(self, part: Sequence[Token]) -> Value:
        """Read a part of an object that is not key: value."""
        return self.assignment(part)

    def element(self, group: Token) -> None:
        """Read a JSX element. React escapes the values in it."""
        attribute = ""
        for part in group.parts:
            if part.kind == ATTRIBUTE:
                attribute = part.value.removesuffix("=")
            elif part.kind == GROUP:
                content = part.parts
                value = self.expression(content) if content else Value()
                if attribute:
                    self.attribute(attribute, value, part.start)
                attribute = ""
            else:
                attribute = ""

    def attribute(self, name: str, value: Value, start: int) -> None:
        """Check the attribute of a JSX element."""

    def new(self, tokens: Sequence[Token], index: int) -> tuple[Value, int]:
        """Read what comes after the word new, without its arguments."""
        value = Value()
        names = []
        while index < len(tokens) and tokens[index].kind == NAME:
            names.append(tokens[index].value)
            self._risky_name(tokens[index])
            index += 1
            if index + 1 < len(tokens) and tokens[index].is_symbol("."):
                index += 1
            else:
                break
        if names:
            known = self.scope.get(names[0])
            is_alias = len(names) == 1 and known and known[1]
            value.path = f"new {known[1] if is_alias else names[-1]}"
        else:
            value.path = "new "
        value.text, value.word = value.path, names[-1] if names else ""
        if index < len(tokens) and tokens[index].is_group("["):  # new String[] {...}
            index += 1
        return value, index

    # Calls

    def call(self, value: Value, group: Token, start: int) -> Value:
        arguments: list[Value] = []
        named: dict[str, Value] = {}
        is_handler, self.is_handler = self.is_handler, self.handles_requests(value)
        for part in self.parts(group):
            if self.keyword_symbol and len(part) > 2 and part[0].kind == NAME and (
                part[1].is_symbol(self.keyword_symbol)
            ):
                given = self.assignment(part[2:])
                named[part[0].value] = given
                self.option(part[0].value, value.path, given, part[0].start)
            else:
                arguments.append(self.assignment(part))
        self.is_handler = is_handler
        return self.apply(Call(value, arguments, named), start)

    def handles_requests(self, value: Value) -> bool:
        """Whether functions passed to this call get their arguments from users."""
        return False

    def apply(self, call: Call, start: int) -> Value:
        """Check a call, and work out what its result still contains."""
        spec, value = self.spec, call.value
        # The original name, if it was imported or stored under another one.
        word = re.split(r"[. ]", value.path)[-1] or value.word
        given = [*call.arguments, *call.named.values()]
        everything = 0
        names: list[str] = []
        for argument in given:
            everything |= argument.flags
            names.extend(argument.names[: _MAX_NAMES - len(names)])
        if word in spec.checking or _CHECK_NAME.search(word):
            self.scope.checked.update(names)
            self.scope.checked.update(value.names)
            self.scope.checked.discard(value.text)
        if any(
            argument.literal and _PLAIN_TYPE.match(argument.literal) for argument in given
        ) and re.search(r"(?i)type|header|set|add", word):
            self.scope.is_plain = True
        for sink in spec.sinks.get(word, ()):
            if _matches(sink.path, value.path):
                self._sink(sink, call, start)
        for risk in spec.risks.get(word, ()):
            if _matches(risk.path, value.path):
                is_problem = risk.when(call) if risk.when else True
                if is_problem is not False:
                    self.report(risk.rule, start, SURE if is_problem else 0)
        special = self.special(call, start)
        if special is not None:
            return special
        result = Value()
        result.path = f"{value.path}()"[-_MAX_TEXT:]
        result.path = spec.aliases.get(result.path, result.path)
        result.text = f"{value.text}()"[-_MAX_TEXT:]
        first = call.arguments[0] if call.arguments else None
        if first is not None and len(given) == 1 and first.literal is not None:
            result.text = f"{value.text}({first.literal[:50]})"[-_MAX_TEXT:]
        result.word = word
        both = everything | value.receiver
        is_passing = word in spec.passing or value.path in spec.passing
        if not value.receiver & DANGERS and _CLEANER_NAME.search(
            value.text.rpartition(".")[0]
        ):
            is_passing = False  # HTMLFilter.filter(value)
        kept = both & (EITHER_RANDOM | (PASSWORD | TEXTS if is_passing else 0))
        if (source := spec.sources.get(result.path)) is not None:
            kept |= source
            if self.scope.is_checked(result.text):
                kept &= ~SURE
            names = [result.text]
        elif word in spec.escaping:
            kept |= both & ~spec.escaping[word] & (DANGERS | SURE | TEXTS)
            if both & HTML and spec.escaping[word] & HTML and word not in _JSON:
                kept |= ESCAPED
        elif word in spec.cleaning:
            kept |= both & (DANGERS | TEXTS)
        elif is_passing or value.receiver & DANGERS and _GETTER.match(word):
            kept |= both & INPUT
            if word in spec.keeps_start:
                start_from = value.receiver or (first.flags if first else 0)
                kept |= start_from & (FIXED | LOCATION)

        if not kept & DANGERS:
            kept &= ~SURE
        if word in spec.adding and value.text:
            holder = value.text.rpartition(".")[0]
            if holder and everything & ~(PASSWORD | SURE):
                self.bind(holder, everything, "", start, is_kept=True)
            kept |= everything | value.receiver
        if is_passing or word in _SIGNATURE_TEXTS:
            kept |= both & MAC
        if any(_contains(result.path, path) for path in spec.signing if path in result.path):
            kept |= MAC
        for path, flag in spec.random.items():
            if path in result.path and _contains(result.path, path):
                kept |= flag
        result.flags = kept
        result.names = [*value.names[:3], *names] if kept & DANGERS else []
        return result

    def special(self, call: Call, start: int) -> Value | None:
        """Calls that need their own code. Returns the result, or None."""
        return None

    # Checks

    def report(self, rule: str, start: int, flags: int) -> None:
        self.found.append((start, f"{self.spec.prefix}-{rule}", bool(flags & SURE)))

    def check(self, danger: int, rule: str, start: int, flags: int) -> None:
        if danger & (URL | REDIRECT) and flags & FIXED:
            return
        if danger & PATH and flags & FIXED_HOST:
            return
        if flags & danger:
            self.report(rule, start, SURE if danger == PASSWORD else flags)

    def _sink(self, sink: Sink, call: Call, start: int) -> None:
        if sink.argument == RECEIVER:
            flags = call.value.receiver
        elif sink.argument == ANY:
            flags = 0
            for argument in (*call.arguments, *call.named.values()):
                flags |= argument.flags
        else:
            argument = call.argument(sink.argument, sink.name)
            flags = argument.flags if argument else 0
        if not flags & sink.danger:
            return
        if sink.danger == HTML and self.scope.is_plain:
            return
        is_problem = sink.when(call) if sink.when else True
        if is_problem is None:
            flags &= ~SURE
        if is_problem is not False:
            self.check(sink.danger, sink.rule, start, flags)

    def option(self, word: str, path: str, value: Value, start: int) -> None:
        """Check a value that is assigned, or given to a function by name."""
        if (setting := self.spec.settings.get(word)) is not None and (
            setting.path in path
        ):
            shown = value.literal if value.literal is not None else value.text
            # The names are for several values joined with |.
            if shown.lower() in setting.values or (
                value.accepts and "accepts" in setting.values
            ) or not shown and any(name.lower() in setting.values for name in value.names):
                self.report(setting.rule, start, SURE if setting.is_sure else 0)
        for sink in self.spec.assigned.get(word, ()):
            if _matches(sink.path, path):
                self._sink(sink, Call(self.name(word), [value], {}), start)
        if word and path == word and _is_weak_secret(word, value.flags):
            self.report("weak-random", start, 0)


def _either(first: int, second: int) -> int:
    """The flags of a value that is one of these two."""
    return (first | second) & ~FIXED | first & second & FIXED


def _matches(pattern: str, path: str) -> bool:
    if pattern.startswith("="):
        return path == pattern[1:]
    if pattern.startswith("*"):
        return path.endswith(pattern[1:]) or path == pattern[2:]
    return path == pattern or path.endswith(f".{pattern}")


def _contains(path: str, part: str) -> bool:
    """Whether a path contains these whole names."""
    at = path.find(part)
    before = path[at - 1 : at]
    return at == 0 or not (before.isalnum() or before in ("_", "$", "/", "."))


def _reduced(value: Value, keep: int) -> Value:
    result = Value(value.flags & keep)
    result.names = value.names
    return result


def _is_weak_secret(name: str, flags: int) -> bool:
    return flags & EITHER_RANDOM == RANDOM and bool(_SECRET_NAME.search(name))


def _in_context(flags: int, before: str | None) -> int:
    """Make an escaped value dangerous again where escaping does not help."""
    if flags & ESCAPED and before and _UNSAFE_CONTEXT.search(before[-_MAX_TEXT:]):
        flags |= HTML
    return flags


def _settle(flags: int) -> int:
    """Finish one of two possible values, so that its start says nothing more."""
    if flags & FIXED:
        flags &= ~(URL | REDIRECT)
    if flags & FIXED_HOST:
        flags &= ~PATH
    return flags & ~(FIXED | LOCATION)


def _text_flags(text: str) -> int:
    flags = 0
    if _SQL_START.match(text):
        flags |= SQL_TEXT
    if _HTML_TAG.search(text):
        flags |= HTML_TEXT
    if prefix := _REDIRECT_PREFIX.match(text):
        flags |= LOCATION
        text = text[prefix.end() :]
    if _HOST_START.match(text):
        flags |= FIXED_HOST
    elif _PATH_START.match(text):
        flags |= FIXED_PATH
    return flags
