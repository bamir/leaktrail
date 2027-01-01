"""Checks for web pages, environment files and the settings of web servers."""

import re
from collections.abc import Iterator

_EXAMPLE = re.compile(r"(?i)\.(?:example|sample|dist|template|tpl|defaults?)(?:\.|$)")
_DEBUG = re.compile(
    r"(?im)^[ \t]{0,20}(?:export[ \t]{1,9})?(?:APP_DEBUG|DJANGO_DEBUG|FLASK_DEBUG|WP_DEBUG|DEBUG)"
    r"[ \t]{0,9}=[ \t]{0,9}[\"']?(?:true|1|on|yes)\b"
)
# Libraries on these servers have a fixed content, so it can be checked.
_LIBRARY = re.compile(
    r"(?i)(?:https?:)?//(?:cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|unpkg\.com|code\.jquery\.com|"
    r"(?:maxcdn|stackpath|netdna)\.bootstrapcdn\.com|ajax\.googleapis\.com/ajax/libs)/"
)
_SCRIPT = re.compile(r"(?i)<script\s([^<>]{1,1000})>")
_SOURCE = re.compile(r"(?i)\bsrc\s{0,9}=\s{0,9}[\"']?([^\s\"'>]{1,500})")
_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.DOTALL)

_SERVER = (
    ("cfg-debug-mode", re.compile(
        r"(?im)^[ \t]{0,40}(?:php_(?:admin_)?(?:flag|value)[ \t]{1,40})?display_errors"
        r"[ \t]{0,40}[= \t][ \t]{0,40}[\"']?(?:on|1|true)\b")),
    ("cfg-debug-mode", re.compile(r"(?i)<compilation\s[^<>]{0,300}?\bdebug\s{0,9}=\s{0,9}\"true\"")),
    ("cfg-debug-mode", re.compile(r"(?i)<customErrors\s[^<>]{0,300}?\bmode\s{0,9}=\s{0,9}\"off\"")),
    ("cfg-directory-listing", re.compile(r"(?im)^[ \t]{0,40}autoindex[ \t]{1,40}on\s{0,9};")),
    ("cfg-directory-listing", re.compile(
        r"(?im)^[ \t]{0,40}Options[ \t](?:[^\n#=]{0,200}[ \t])?\+?Indexes\b")),
    ("cfg-old-tls", re.compile(
        r"(?im)^[ \t]{0,40}ssl_protocols[ \t][^;\n#]{0,200}?\b(?:SSLv[23]|TLSv1(?:\.1)?(?=[\s;]))")),
    ("cfg-old-tls", re.compile(
        r"(?im)^[ \t]{0,40}SSLProtocol[ \t](?:[^\n#]{0,200}?[ \t])?\+?(?:SSLv[23]|TLSv1(?:\.1)?(?=\s|$))")),
)


def find_in_environment(text: str, path: str) -> Iterator[tuple[int, str, bool]]:
    name = path.rpartition("/")[2]
    if _EXAMPLE.search(name):
        return
    for found in _DEBUG.finditer(text):
        yield found.start(), "cfg-debug-mode", bool(re.search(r"(?i)prod", name))


def find_in_server(text: str, path: str) -> Iterator[tuple[int, str, bool]]:
    for rule, pattern in _SERVER:
        for found in pattern.finditer(text):
            yield found.start() + len(found[0]) - len(found[0].lstrip()), rule, (
                rule != "cfg-debug-mode")


def find_in_page(text: str, path: str) -> Iterator[tuple[int, str, bool]]:
    if "script" not in text.lower():
        return
    # Keep the length, so that the positions stay the same.
    text = _COMMENT.sub(lambda comment: re.sub(r"[^\n]", " ", comment[0]), text)
    for script in _SCRIPT.finditer(text):
        source = _SOURCE.search(script[1])
        if source and _LIBRARY.match(source[1]) and "integrity" not in script[1].lower():
            yield script.start(), "cfg-script-without-check", True
