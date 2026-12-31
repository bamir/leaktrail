"""Find likely passwords: random-looking values assigned to telling names."""

import re
from collections.abc import Iterator
from pathlib import PurePosixPath

from leaktrail.detectors import filters
from leaktrail.detectors.rules import Rule

_PASSWORD_WORDS = r"passwords?|passwd|passphrase|pwd"
_KEY_WORDS = (
    r"secrets?|tokens?|credentials?|"
    r"(?:api|access|auth|private|encryption|signing|master)[_-]?key"
)
# The beginnings of all these names, and what can stand before "key".
_FIRST_WORDS = ("passw", "passphrase", "pwd", "secret", "token", "credential")
_KEY_KIND = re.compile(r"(?:api|access|auth|private|encryption|signing|master)[_-]?$")
_LONGEST_KIND = len("encryption_")
_NAME = (
    rf"(?i:(?:(?P<password>{_PASSWORD_WORDS})|{_KEY_WORDS}))"
    r"(?P<tail>[A-Za-z0-9_.-]{0,30})"
)
_ASSIGN = (
    r"\\?[\"'`]?\]?\s{0,5}(?::\s?[A-Za-z]{1,20}\s?=|:=|=>|={1,3}|:|"
    r";s:\d{1,6}:)\s{0,5}"  # "name";s:5:"value" is how PHP stores a list as text
)

_QUOTED = re.compile(
    _NAME + _ASSIGN + r"[bru]?\\?"
    r"(?:\"(?P<double>[^\"\r\n]{6,200})\"|'(?P<single>[^'\r\n]{6,200})'"
    r"|`(?P<back>[^`\r\n]{6,200})`)"
)
# NAME=value or name: value, alone on a line of a configuration file.
_UNQUOTED = re.compile(
    _NAME + r"[ \t]{0,5}[:=][ \t]{0,5}(?P<value>[^\s\"'`]{6,200})[ \t]*(?=[\r\n#]|$)"
)
# Password=value; inside a connection string.
_CONNECTION = re.compile(
    r"(?i:[;\"'][ \t]?(?P<password>password|pwd)(?P<tail>)[ \t]?=[ \t]?)"
    r"(?P<value>[^;\s\"'<>]{6,128})(?=[;\"'])"
)

# Names such as "tokenizer", "password_field" or "secretName" hold no secret.
_HARMLESS_TAIL = re.compile(
    r"(?i:^(?:iz|is|less|ary|ed)|"
    r"(?:name|url|uri|path|file|dir|field|input|label|type|hash|length|size|"
    r"count|limit|min|max|policy|rule|regex|pattern|format|prefix|header|"
    r"placeholder|text|title|message|msg|error|hint|help|description|"
    r"expiry|expires|expiration|ttl|status|version|manager|provider|"
    r"class|column|param|parameter|endpoint|ref|arn)s?$)"
    r"|(?:^|[_.-])id$|I[dD]$"
)

_CONFIG_SUFFIXES = frozenset(
    ".env .ini .cfg .conf .config .properties .yml .yaml .toml .sh .bash .zsh "
    ".ps1 .bat .cmd .tfvars .npmrc .pypirc .netrc .txt".split()
)
_CONFIG_NAMES = ("dockerfile", ".env", "credentials", ".npmrc", ".pypirc", ".netrc")

_KEYWORDS = ("pass", "pwd", "secret", "token", "credential", "key")

RULE = Rule(
    id="generic-secret",
    name="Likely password or secret",
    pattern=_QUOTED,
    keywords=_KEYWORDS,
    severity="medium",
    severity_in_tests="low",
    confidence="low",
    fix=(
        "Check whether the value is a real password or key.",
        "If it is, change it wherever it is used, so the old value stops working.",
        "Load the new value from an environment variable or a secret manager.",
    ),
)


def find(text: str, path: str = "") -> Iterator[Iterator[tuple[int, int]]]:
    """Yield, for each way of writing a value, where likely secrets are."""
    lowered = text.lower()
    if not any(keyword in lowered for keyword in _KEYWORDS):
        return
    # Trying the patterns at every character is slow, so they are only tried
    # where a name is. A few letters get longer in lower case, which moves
    # everything after them.
    names = connections = None
    if len(lowered) == len(text):
        names = _name_starts(lowered)
        connections = [
            start
            for name in names if lowered.startswith(("password", "pwd"), name)
            for start in (name - 2, name - 1) if start >= 0 and text[start] in ";\"'"
        ]
    yield _apply(_QUOTED, text, names)
    yield _apply(_CONNECTION, text, connections)
    if _is_config(path):
        yield _apply(_UNQUOTED, text, names)


def _name_starts(lowered: str) -> list[int]:
    """Every place where a name that _NAME accepts can start, in order."""
    starts = []
    for word in _FIRST_WORDS:
        position = lowered.find(word)
        while position >= 0:
            starts.append(position)
            position = lowered.find(word, position + 1)
    position = lowered.find("key")
    while position >= 0:
        if before := _KEY_KIND.search(lowered, max(0, position - _LONGEST_KIND), position):
            starts.append(before.start())
        position = lowered.find("key", position + 1)
    return sorted(starts)


def _matches(
    pattern: re.Pattern[str], text: str, starts: list[int] | None
) -> Iterator[re.Match[str]]:
    """The same matches as finditer, but only tried at these places."""
    if starts is None:
        yield from pattern.finditer(text)
        return
    end = 0
    for start in starts:
        if start >= end and (found := pattern.match(text, start)):
            end = found.end()
            yield found


def _apply(
    pattern: re.Pattern[str], text: str, starts: list[int] | None
) -> Iterator[tuple[int, int]]:
    """Yield the start and end of each likely secret, in order."""
    for found in _matches(pattern, text, starts):
        if _HARMLESS_TAIL.search(found["tail"]):
            continue
        group = next(
            name
            for name in ("double", "single", "back", "value")
            if found.groupdict().get(name) is not None
        )
        start, end = found.span(group)
        if text[end - 1] == "\\":  # closing quote was escaped: \"value\"
            end -= 1
        if _is_likely_secret(
            text[start:end],
            is_password=found["password"] is not None,
            is_quoted=group != "value",
        ):
            yield start, end


def _is_config(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return name.startswith(_CONFIG_NAMES) or name.endswith(tuple(_CONFIG_SUFFIXES))


def _is_likely_secret(value: str, *, is_password: bool, is_quoted: bool) -> bool:
    if any(character.isspace() for character in value):
        return False  # almost always a sentence shown to a user
    if filters.is_placeholder(value) or filters.is_ordinary_value(value):
        return False
    if not is_quoted and re.search(r"[(){}\[\]]|^[&*!|>]", value):
        return False  # code, or YAML syntax

    has_letter = any(character.isalpha() for character in value)
    has_digit = any(character.isdigit() for character in value)
    if is_password:
        # Without a digit or symbol, the value is usually an ordinary word or
        # the name of a variable, such as "newPassword".
        has_symbol = any(
            character.isascii() and not character.isalnum() and character not in "_-./:"
            for character in value
        )
        return (
            has_letter and (has_digit or has_symbol) and filters.entropy(value) >= 2.5
        )
    # Names such as "token" are common in ordinary code, so ask for more.
    return (
        len(value) >= 12
        and has_letter
        and has_digit
        and filters.entropy(value) >= 3.0
    )
