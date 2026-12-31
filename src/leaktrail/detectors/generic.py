"""Find likely passwords: random-looking values assigned to telling names."""

import base64
import re
from collections.abc import Iterator
from pathlib import PurePosixPath

from leaktrail.detectors import filters
from leaktrail.detectors.rules import Rule

_PASSWORD_WORDS = (
    r"passwords?|passwd|passphrase|pwd|"
    r"(?<![a-z])(?:pass|pw)(?![a-z])"  # not in "bypass" or "passed"
)
_KEY_KINDS = (
    "access|account|admin|api|app|application|auth|client|consumer|encryption|"
    "license|master|private|service|shared|signing|storage"
)
_KEY_WORDS = (
    r"secrets?|tokens?|credentials?|"
    rf"(?:{_KEY_KINDS})[_-]?key"
)
# The beginnings of all these names, and what can stand before "key".
_FIRST_WORDS = ("pass", "pw", "secret", "token", "credential")
_KEY_KIND = re.compile(rf"(?:{_KEY_KINDS})[_-]?$")
_LONGEST_KIND = len("application_")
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

_VALUE_END = r"(?=[\s\"'`&;|<>,)]|$)"
# DB_PASSWORD=value, as in a command or a list of settings, in any file.
_VARIABLE = re.compile(
    rf"(?:(?P<password>PASSWORD|PASSWD|PASSPHRASE|PWD|(?<![A-Z])(?:PASS|PW)(?![A-Z]))"
    rf"|SECRET|TOKEN|CREDENTIALS?|(?:{_KEY_KINDS.upper()})_?KEY)"
    r"(?P<tail>[A-Z0-9_]{0,30})=(?P<value>[^\s\"'`&;|<>,()\\]{6,200})" + _VALUE_END
)
# --password=value and ?token=value
_OPTION = re.compile(
    rf"(?i:(?:(?<=-)|(?<=[?&]))(?:(?P<password>{_PASSWORD_WORDS})|{_KEY_WORDS}))(?P<tail>)"
    r"(?:=|(?<=[a-z])[ ])(?P<value>[^\s\"'`&;|<>,()\\-][^\s\"'`&;|<>,()\\]{5,199})" + _VALUE_END
)
# Authorization: Bearer value
_BEARER = re.compile(
    r"(?i:bearer)(?P<password>(?!))?(?P<tail>)[ ]{1,3}"
    r"(?P<value>[A-Za-z0-9._~+/-]{20,2000}={0,2})(?![A-Za-z0-9._~+/=-])"
)
# Authorization: Basic value, where the value is "name:password" in base64.
_BASIC = re.compile(
    r"(?i:basic)[ ]{1,3}([A-Za-z0-9+/]{8,400}={0,2})(?![A-Za-z0-9+/=_-])"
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

# "from_secret: name" in Drone says which stored secret to use.
_FROM_SECRET = re.compile(r"(?i:from_secret)(?![A-Za-z0-9_.-])")

# Words such as "newpassword" or "required" say something about a password.
_ABOUT_PASSWORDS = re.compile(
    r"(?i:pass|pwd|secret|token|^(?:string|boolean|disabled|enabled|encrypted|"
    r"unchanged|undefined|optional|required|nullable|variable|parameter)$)"
)
# In translated texts, "password: Kennwort" is a label.
_TRANSLATION = re.compile(r"(?i:(?:^|/)(?:locales?|i18n|lang|languages?|translations?)/)")

_CONFIG_SUFFIXES = frozenset(
    ".env .ini .cfg .conf .config .properties .yml .yaml .toml .sh .bash .zsh "
    ".ps1 .bat .cmd .tfvars .npmrc .pypirc .netrc .txt".split()
)
_CONFIG_NAMES = ("dockerfile", ".env", "credentials", ".npmrc", ".pypirc", ".netrc")

_KEYWORDS = ("pass", "pw", "secret", "token", "credential", "key", "basic ", "bearer ")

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
BASIC_RULE = Rule(
    id="basic-authorization",
    name="Password in an Authorization header",
    pattern=_BASIC,
    keywords=("basic ",),
    severity="high",
    severity_in_tests="low",
    confidence="low",
    fix=(
        "Change the password of this account on the server it belongs to.",
        "Load the new one from an environment variable or a secret manager.",
        "Check the server's access logs for use you do not recognize.",
    ),
)
RULES = (RULE, BASIC_RULE)


def find(text: str, path: str = "") -> Iterator[tuple[Rule, Iterator[tuple[int, int]]]]:
    """Yield, for each way of writing a value, where likely secrets are."""
    lowered = text.lower()
    if not any(keyword in lowered for keyword in _KEYWORDS):
        return
    # Trying the patterns at every character is slow, so they are only tried
    # where a name is. A few letters get longer in lower case, which moves
    # everything after them.
    names = connections = bearers = None
    if len(lowered) == len(text):
        names = _name_starts(lowered)
        connections = [
            start
            for name in names if lowered.startswith(("password", "pwd"), name)
            for start in (name - 2, name - 1) if start >= 0 and text[start] in ";\"'"
        ]
        bearers = _positions(lowered, "bearer ")
    if "basic " in lowered:
        yield BASIC_RULE, _basic(text)
    yield RULE, _apply(_QUOTED, text, names)
    yield RULE, _apply(_CONNECTION, text, connections)
    if _is_config(path):
        is_translation = _TRANSLATION.search(path) is not None
        yield RULE, _apply(_UNQUOTED, text, names, is_translation)
    yield RULE, _apply(_VARIABLE, text, names)
    yield RULE, _apply(_OPTION, text, names)
    yield RULE, _apply(_BEARER, text, bearers)


def _basic(text: str) -> Iterator[tuple[int, int]]:
    for found in _BASIC.finditer(text):
        try:
            decoded = base64.b64decode(found[1], validate=True).decode("utf-8")
        except ValueError:  # an ordinary word, or cut off
            continue
        user, colon, password = decoded.partition(":")
        if colon and user and password and decoded.isprintable():
            if not filters.is_placeholder(password):
                yield found.span(1)


def _positions(text: str, word: str) -> list[int]:
    found = []
    position = text.find(word)
    while position >= 0:
        found.append(position)
        position = text.find(word, position + 1)
    return found


def _name_starts(lowered: str) -> list[int]:
    """Every place where a name that _NAME accepts can start, in order."""
    starts = [start for word in _FIRST_WORDS for start in _positions(lowered, word)]
    for position in _positions(lowered, "key"):
        if before := _KEY_KIND.search(lowered, max(0, position - _LONGEST_KIND), position):
            starts.append(before.start())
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
    pattern: re.Pattern[str], text: str, starts: list[int] | None,
    is_translation: bool = False,
) -> Iterator[tuple[int, int]]:
    """Yield the start and end of each likely secret, in order."""
    for found in _matches(pattern, text, starts):
        if _HARMLESS_TAIL.search(found["tail"]):
            continue
        if _FROM_SECRET.match(text, max(0, found.start() - len("from_"))):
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
            is_translation=is_translation,
        ):
            yield start, end


def _is_config(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return name.startswith(_CONFIG_NAMES) or name.endswith(tuple(_CONFIG_SUFFIXES))


def _is_likely_secret(
    value: str, *, is_password: bool, is_quoted: bool, is_translation: bool
) -> bool:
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
        # Settings and commands hold the value itself, so there it counts anyway.
        is_word = (
            not is_quoted and not is_translation and len(value) >= 8
            and not _ABOUT_PASSWORDS.search(value)
        )
        return (
            has_letter and (has_digit or has_symbol or is_word)
            and filters.entropy(value) >= 2.5
        )
    # Names such as "token" are common in ordinary code, so ask for more.
    return (
        len(value) >= 12
        and has_letter
        and has_digit
        and filters.entropy(value) >= 3.0
    )
