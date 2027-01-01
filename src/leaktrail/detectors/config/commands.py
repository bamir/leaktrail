"""Commands that download something without the protection they should have."""

import re
from collections.abc import Iterator

# Every repeat has a limit, so a crafted file cannot make these hang.
# The letters before the k are options without a value, unlike the o in "-ok".
_UNCHECKED = re.compile(
    r"\bcurl\b(?:[^\n|;&]|\\\r?\n){0,300}?\s(?:-[fgijlnsvIJLNORS#]{0,8}k[a-zA-Z]{0,8}|--insecure)(?=[\s\"']|$)"
    r"|\bwget\b(?:[^\n|;&]|\\\r?\n){0,300}?\s--no-check-certificate\b"
    r"|\bstrict-ssl[ =]false\b"
    r"|\bhttp\.sslVerify[ =]\"?false\b"
    r"|\bGIT_SSL_NO_VERIFY[ =]\"?(?:1|true)\b"
    r"|\bNODE_TLS_REJECT_UNAUTHORIZED[ =][\"']?0\b"
    r"|\bPYTHONHTTPSVERIFY[ =][\"']?0\b"
)
_RUN = re.compile(r"\|\s{0,20}(?:sudo\s{1,9})?(?:ba|z|da)?sh\b")
_PLAIN = re.compile(r"\b(?:curl|wget)\s(?:.{0,300}?\s)?[\"']?http://(?P<host>\[[0-9a-fA-F:.]{1,45}\]|[^\s/\"':]{1,253})", re.DOTALL)
_COMMAND_END = re.compile(r"[|;&]|(?<!\\)(?<!\\\r)\n")
_THIS_COMPUTER = re.compile(r"(?i)(?<![\w-])(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?!\.?[\w-])|\[::1\]")
_IN_QUOTES = re.compile(r"'[^'\n]*'|\"[^\"\n]*\"")
_COMMENT = re.compile(r"(?:^|\s)#")


def find(text: str, offset: int = 0) -> Iterator[tuple[int, str, bool]]:
    for found in _UNCHECKED.finditer(text):
        if _is_comment(text, found.start()):
            continue
        end = text.find("\n", found.end())
        command = text[found.start() : found.end() + 300 if end < 0 else min(end, found.end() + 300)]
        # A test of whether the program itself answers.
        if not _THIS_COMPUTER.search(command):
            yield offset + found.start(), "cfg-tls-check-disabled", True
    for run in _RUN.finditer(text):
        before = text[max(0, run.start() - 400) : run.start()]
        if "http://" not in before:
            continue
        ends = [end.end() for end in _COMMAND_END.finditer(before)]
        start = ends[-1] if ends else 0
        download = _PLAIN.search(before, start)
        if download and not _THIS_COMPUTER.match(download["host"]):
            position = run.start() - len(before) + download.start()
            if not _is_comment(text, position):
                yield offset + position, "cfg-unencrypted-download", True


def _is_comment(text: str, position: int) -> bool:
    start = text.rfind("\n", max(0, position - 500), position) + 1
    before = text[max(start, position - 500) : position]
    return bool(_COMMENT.search(_IN_QUOTES.sub("", before)))
