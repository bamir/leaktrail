"""Recognize values that look like secrets but are not."""

import math
import re
from collections import Counter

# Words that only appear in values meant to be replaced. They must stand apart
# from other letters, so that random keys are not dropped by chance.
_PLACEHOLDER_WORD = re.compile(
    r"(?i)(?<![a-z])(?:your|example|sample|dummy|fake|placeholder|insert|"
    r"replace|redacted|filtered|masked|hidden|todo|fixme|"
    r"changeme|change[_-]?(?:me|this|it)|"
    r"(?:some|enter|put)[_-])(?![a-z])"
    r"|(?i:<[a-z][a-z0-9 _.-]*>)"
    r"|EXAMPLE(?:KEY)?$"
)
_YOUR_THING = re.compile(
    r"(?i)(?<![a-z])your(?:api|app|access|secret|token|key|pass)"
)
# "A" is left out because real encoded keys contain long runs of it.
_SAME_CHARACTER = re.compile(r"([^A])\1{5,}|x{4,}|X{4,}|\*{3,}|\.{3,}")
_SHORTENED = re.compile(r"\*{3,}|\.{3,}")
# Longer random values contain something like "xxxx" by chance.
_LONG = 200
_COUNTING = re.compile(r"(?i)0123456789|1234567890|abcdefghij")

_REFERENCE = re.compile(
    r"\$\{|\$\(|\{\{|#\{|<%|%\(|\{[A-Za-z_][\w.]*\}"  # template syntax
    r"|^\$[A-Z_][A-Z0-9_]*$|^\$[a-z_]+$|^%[A-Za-z_]\w*%$|^\$env:"
    r"|(?:process\.env|os\.environ|getenv|import\.meta\.env|secrets\.)"
    r"|^(?:env|vault|ssm|secretsmanager|file|arn|op|ref|kms):"
    r"|^ENC[\[(]"
    r"|^\$[a-z_]\w*(?:\[\w+\]|->\w)"  # "$user[0]:$user[1]" in PHP
    r"|^\w+\[\w+=[\w-]+\]$"  # input[type=password] in a style sheet
    r"|^(?i:anon(?:ymous)?@)"  # the usual password of an open FTP server
)
_PLACEHOLDER_PATTERNS = (
    _PLACEHOLDER_WORD,
    _YOUR_THING,
    _SAME_CHARACTER,
    _COUNTING,
    _REFERENCE,
)
_LOCATION = re.compile(
    r"^(?:[a-z][a-z0-9+.-]*://|(?:\.{0,2}|~)/(?:[\w.-]+/)*[\w-]+[.:]?\w*$)"
)
# Yarn writes a version as "npm:^1.2.3", or "npm:other-name@^1.2.3".
_VERSION = re.compile(
    r"^(?:npm:(?:@?[\w./-]{1,100}@)?)?[\^~<>=v\s]*\d+(?:\.(?:\d+|x|\*))+(?:[-+.\s|].*)?$"
)

_COMMON_WORDS = frozenset(
    "password passwd passphrase pass secret token apikey changeit default none "
    "null nil true false undefined unknown required optional postgres mysql root "
    "admin guest user username test testing string tiger".split()
)


def entropy(value: str) -> float:
    """Shannon entropy in bits per character. Higher means more random."""
    length = len(value)
    if not length:
        return 0.0
    return -sum(
        count / length * math.log2(count / length)
        for count in Counter(value).values()
    )


def is_placeholder(value: str) -> bool:
    """True for example values, and for references to where a secret is kept."""
    if value.lower().strip("_-. ") in _COMMON_WORDS:
        return True
    if len(value) > _LONG:
        return bool(_SHORTENED.search(value))
    return any(pattern.search(value) for pattern in _PLACEHOLDER_PATTERNS)


def is_ordinary_value(value: str) -> bool:
    """True for file paths, web addresses and version numbers."""
    return bool(_LOCATION.search(value) or _VERSION.search(value))
