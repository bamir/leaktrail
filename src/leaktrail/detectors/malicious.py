"""Find code that looks planted: web shells, disguised code, miners and similar.

These are patterns of known tricks. Unlike the checks for risky code, they run on
every file version of the history, so they have to be fast: a text is searched
for plain words first, and only then for patterns. Every pattern has limited
repeats, so that a crafted file cannot make matching hang.
"""

import json
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from itertools import islice

from leaktrail.detectors.code.language import CodeRule, _load

_MAX_TRIED = 1000  # places that one check looks at in a text
_MAX_FOUND = 50  # findings in a text

# Kinds of files
PHP, SCRIPT, PYTHON, SHELL, POWERSHELL, CONFIG, IMAGE, OTHER = (
    "php", "script", "python", "shell", "powershell", "config", "image", "other"
)
_CODE = frozenset({PHP, SCRIPT, PYTHON, SHELL, POWERSHELL, OTHER})
_KINDS = {
    PHP: "php phtml inc php3 php4 php5 php7 php8 phar module",
    SCRIPT: "js mjs cjs jsx ts tsx mts cts vue svelte html htm",
    PYTHON: "py pyw pth",
    SHELL: "sh bash zsh ksh yml yaml mk",
    POWERSHELL: "ps1 psm1 bat cmd vbs",
    CONFIG: "json conf cfg ini toml env htaccess",
    IMAGE: "jpg jpeg png gif ico bmp webp",
    OTHER: "java kt cs go rb pl lua rs c cc cpp h gradle groovy",
}
_BY_SUFFIX = {suffix: kind for kind, names in _KINDS.items() for suffix in names.split()}
_SHELL_NAMES = ("dockerfile", "makefile", "jenkinsfile", "containerfile")
# Text for people. It can describe an attack without being one.
_DOCUMENTS = frozenset("md mdx rst adoc txt csv po pot patch diff log".split())
_PHP_START = re.compile(r"<\?php\b", re.IGNORECASE)
_INTERPRETER = re.compile(r"#![^\n]{0,80}?(python|node|php|sh)(?:js)?[\d.]{0,8}(?!\w)")


_BRACKETS = re.compile(r"[();\n]")
_MAX_BRACKETS = 5_000  # that are followed to find the end of a statement

# These describe a whole file. Any change to it can bring something new.
WHOLE_FILE = frozenset({"mal-php-in-image", "mal-scrambled-code", "mal-invisible-text"})


def rules() -> dict[str, CodeRule]:
    return _load("malicious.toml")


@dataclass(frozen=True)
class Suspicion:
    """A place in a text that looks malicious."""

    rule_id: str
    start: int
    is_sure: bool
    # What makes it the same finding elsewhere. None stands for the path.
    same: str | None


@dataclass(frozen=True)
class _Check:
    rule_id: str
    kinds: frozenset[str]
    # The slow patterns are tried only if the text has a word of every group. A
    # word with a capital must appear like that. Others can be in any case.
    words: tuple[tuple[str, ...], ...]
    find: Callable[[str], Iterable[re.Match[str]]]
    is_sure: bool = True


def find(text: str, path: str) -> list[Suspicion]:
    """Return at most one suspicion per line, in order of position."""
    kinds = kinds_of(text, path)
    if not kinds:
        return []
    lowered = text.lower()
    found: dict[int, Suspicion] = {}
    spans: dict[int, list[tuple[int, int]]] = {}
    for suspicion, match in _all(text, lowered, path, kinds):
        # The start of the line, so that each line counts once. Earlier checks
        # describe a problem better, so they win.
        line = text.rfind("\n", 0, suspicion.start)
        found.setdefault(line, suspicion)
        if match:
            # All of the suspicious code on the line, each part once. Without the
            # data that is decoded, a baseline would hide other code.
            known = spans.setdefault(line, [])
            if not any(start <= match.start() and match.end() <= end for start, end in known):
                known.append((match.start(), _statement_end(text, match)))
        if len(found) == _MAX_FOUND:
            break
    return [
        replace(suspicion, same="\n".join(
            re.sub(r"\s+", "", text[start:end]) for start, end in sorted(spans[line])
        )) if suspicion.same == "" else suspicion
        for line, suspicion in sorted(found.items())
    ]


def is_document(path: str) -> bool:
    """True for text that people read, and that nothing runs."""
    _, dot, suffix = path.rpartition("/")[2].lower().rpartition(".")
    return bool(dot) and suffix in _DOCUMENTS


def kinds_of(text: str, path: str) -> frozenset[str]:
    if is_document(path):
        return frozenset()
    name = path.rpartition("/")[2].lower()
    suffix = name.rpartition(".")[2]
    kinds = set()
    if suffix in _BY_SUFFIX:
        kinds.add(_BY_SUFFIX[suffix])
    elif name.startswith(_SHELL_NAMES):
        kinds.add(SHELL)
    elif found := _INTERPRETER.match(text):
        kinds.add({"python": PYTHON, "node": SCRIPT, "php": PHP}.get(found.group(1), SHELL))
    # A web server can be told to run any file as PHP. Source code of another
    # language is more likely to have it in a string.
    if (not kinds & _CODE or suffix in ("html", "htm")) and _PHP_START.search(text):
        kinds.add(PHP)
    if PHP in kinds:
        kinds.add(SCRIPT)  # pages hold scripts too
    return frozenset(kinds)


def _all(text: str, lowered: str, path: str, kinds: frozenset[str]) -> Iterator[
    tuple[Suspicion, re.Match[str] | None]
]:
    """Yield suspicions, with a match if its code decides what is the same finding."""
    name = path.rpartition("/")[2].lower()
    if IMAGE in kinds and (run := _PHP_START.search(text)):
        yield Suspicion("mal-php-in-image", run.start(), True, None), None
    for check in _CHECKS:
        if kinds & check.kinds and _has_words(text, lowered, check.words):
            for number, match in enumerate(check.find(text)):
                if number == _MAX_TRIED:
                    break
                if not _in_comment(text, match.start()):
                    yield Suspicion(check.rule_id, match.start(), check.is_sure, ""), match
    if name in ("package.json", "composer.json"):
        for suspicion in _install_scripts(text, lowered):
            yield suspicion, None
    elif name == "setup.py" and _DOWNLOADS.search(text) and (run := _RUNS.search(text)):
        same = "".join(
            text[match.start() : _statement_end(text, match)] for pattern in (_DOWNLOADS, _RUNS)
            for match in islice(pattern.finditer(text), _MAX_FOUND)
        )
        yield Suspicion("mal-install-script", run.start(), False, re.sub(r"\s+", "", same)), None
    elif name.endswith(".pth") and (run := _PTH_CODE.search(text)):
        yield Suspicion("mal-install-script", run.start(), True, ""), run
    elif name == "tasks.json" and "folderopen" in lowered and (run := _FETCHES.search(text)):
        yield Suspicion("mal-install-script", run.start(), False, ""), run
    if SCRIPT in kinds and lowered.count("_0x") >= 20 and (run := _SCRAMBLED.search(text)):
        yield Suspicion("mal-scrambled-code", run.start(), False, None), None
    if not text.isascii() and kinds & _CODE:
        if run := _INVISIBLE.search(text):
            yield Suspicion("mal-invisible-text", run.start(), True, None), None
        elif run := _REORDERED.search(text):
            yield Suspicion("mal-reordered-text", run.start(), False, ""), run


def _statement_end(text: str, match: re.Match[str]) -> int:
    """Return where the matched code ends, with the data it is given.

    The data can go on over several lines, until the brackets are closed.
    """
    depth = 0
    for number, found in enumerate(_BRACKETS.finditer(text, match.start())):
        if number == _MAX_BRACKETS:
            return len(text)
        if found.group() == "(":
            depth += 1
        elif found.group() == ")":
            depth -= 1
        elif depth <= 0 and found.start() >= match.end():
            return found.start()
    return len(text)


def _has_words(text: str, lowered: str, groups: tuple[tuple[str, ...], ...]) -> bool:
    return all(
        any(word in (lowered if word == word.lower() else text) for word in group)
        for group in groups
    )


def _in_comment(text: str, position: int) -> bool:
    """True if the line is only a comment, as in documentation of a function."""
    start = text.rfind("\n", 0, position) + 1
    before = text[start : min(position, start + 200)].lstrip()
    if before.startswith(("//", "#")):
        return "?>" not in before
    if before.startswith(("*", "/*")):
        return text.rfind("/*", 0, position) > text.rfind("*/", 0, position)
    return False


# PHP. "_DECODE" also covers the brackets and the @ around such a call.

_DECODERS = (
    r"(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin"
    r"|convert_uudecode|rawurldecode|urldecode|pack)"
)
_DECODE = rf"(?:@\s{{0,5}}|\(\s{{0,5}}|(?:{_DECODERS}|stripslashes|trim)\s{{0,5}}\(\s{{0,5}})"
_INPUT = (
    r"(?:\$(?:_(?:GET|POST|REQUEST|COOKIE)\b|_SERVER\s{0,3}\[\s{0,3}[\"']HTTP_"
    r"|HTTP_RAW_POST_DATA\b|\{\s{0,3}[\"']_(?:GET|POST|REQUEST|COOKIE)[\"'])"
    r"|file_get_contents\s{0,5}\(\s{0,5}[\"']php://input)"
)
_INDEX = r"(?:\s{0,3}[\[{][^\]}\n]{1,80}[\]}])"
_COMMAND = r"(?:system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec)"
_NOT_METHOD = r"(?<![\w>:$])"
_CLOSING_TAG = r"(?:[\"']\s{0,3}\?>\s{0,3}[\"']\s{0,3}\.\s{0,3})?"

# JavaScript
_JS_EVAL = r"(?:(?<![\w.$])|(?<=window\.)|(?<=global\.)|(?<=globalThis\.))eval\)?\s{0,3}\(\s{0,5}"
_JS_FUNCTION = r"\bFunction\s{0,3}\(\s{0,5}(?:[\"'`]\w{0,30}[\"'`]\s{0,3},\s{0,5}){0,5}"
_JS_DECODE = (
    r"(?:(?:window|global|globalThis)\.)?"
    r"(?:atob|unescape|decodeURIComponent|String\.fromCharCode|Buffer\.from)\s{0,3}\("
)
# Python
_PY_RUN = r"(?<![\w.])(?:exec|eval)\s{0,3}\(\s{0,5}(?:compile\s{0,3}\(\s{0,5})?"

# Addresses on the internet without a name. Local ones are left out.
_BARE_ADDRESS = (
    r"(?!127\.|10\.|0\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)"
    r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
)
_THROWAWAY = (
    r"(?:webhook\.site|[\w-]{1,70}\.(?:oast\.(?:fun|pro|live|site|online|me)"
    r"|burpcollaborator\.net|oastify\.com|m\.pipedream\.net|requestbin\.net))"
)
_PASTES = (
    r"(?:pastebin\.com|paste\.ee|rentry\.co|transfer\.sh|[\w-]{1,70}\.ngrok(?:-free)?\.(?:io|app|dev)"
    r"|[\w-]{1,70}\.trycloudflare\.com)"
)
_INTO_SHELL = r"(?:sudo\s{1,5})?(?:/bin/|/usr/bin/)?(?:env\s)?(?:(?:ba|z|k|da)?sh|python[23]?|perl|php|node)\b"
_KEY_FILES = (
    r"(?:\.ssh/id_\w{2,10}|\.aws/credentials|\.npmrc|\.git-credentials|\.pypirc|/etc/shadow"
    r"|\.docker/config\.json|\.kube/config)"
)


def _pattern(*patterns: str, flags: int = 0) -> Callable[[str], Iterator[re.Match[str]]]:
    return re.compile("|".join(patterns), flags).finditer


def _near(anchor: str, other: str, distance: int, flags: int = 0):
    """Matches of one pattern that have another one close to them."""
    first, second = re.compile(anchor, flags), re.compile(other, flags)

    def search(text: str) -> Iterator[re.Match[str]]:
        for number, match in enumerate(first.finditer(text)):
            if number == _MAX_TRIED:
                break
            if second.search(text, max(0, match.start() - distance), match.end() + distance):
                yield match

    return search


# A name such as "ba" . "se64_decode", "\x65val" or chr(101) . chr(118) . "al"
_PIECE = r"(?:\"[\w\\]{1,60}\"|'[\w\\]{1,60}'|chr\(\s{0,3}\d{1,3}\s{0,3}\))"
_SPELLED = re.compile(rf"{_PIECE}(?:\s{{0,3}}[.+]\s{{0,3}}{_PIECE}){{1,20}}", re.IGNORECASE)
_ESCAPED = re.compile(r"\"\w{0,20}(?:\\x[0-9a-fA-F]{2}|\\[0-7]{2,3})[\w\\]{1,80}\"")
_PART = re.compile(
    r"\\x([0-9a-fA-F]{2})|\\([0-7]{2,3})|chr\(\s*(\d+)\s*\)|(\w)", re.IGNORECASE
)
_HIDDEN_NAMES = frozenset(
    "eval assert system exec shell_exec passthru proc_open base64_decode gzinflate "
    "gzuncompress str_rot13 create_function child_process".split()
)


def _spelled(text: str) -> Iterator[re.Match[str]]:
    for pattern in (_SPELLED, _ESCAPED):
        for match in pattern.finditer(text):
            if len(match.group()) < 400 and _spell(match.group()).lower() in _HIDDEN_NAMES:
                yield match


def _spell(pieces: str) -> str:
    return "".join(
        chr(int(part[1], 16)) if part[1]
        else chr(int(part[2], 8)) if part[2]
        else chr(int(part[3])) if part[3]
        else part[4]
        for part in _PART.finditer(pieces)
    )


_ADDRESS = re.compile(r"\b(?:https?|ftp)://", re.IGNORECASE)
_TRUSTED = re.compile(
    r"https://(?:(?:(?:community\.)?chocolatey\.org|get\.scoop\.sh|astral\.sh|aka\.ms|dot\.net)"
    # The whole name of the server, so that a longer one does not count.
    r"(?=[/\s)]|[\"']\s{0,3}(?:[)|;]|$)|$)"
    r"|raw\.githubusercontent\.com/(?:scoopinstaller|chocolatey|microsoft|dotnet)/)",
    re.IGNORECASE,
)


def _powershell_download(text: str) -> Iterator[re.Match[str]]:
    for match in _POWERSHELL_DOWNLOAD(text):
        end = text.find("\n", match.end(), match.end() + 300)
        line = text[match.start() : end if end >= 0 else match.end() + 300]
        addresses = [found.start() for found in _ADDRESS.finditer(line)]
        if not addresses or not all(_TRUSTED.match(line, start) for start in addresses):
            yield match


_POWERSHELL_DOWNLOAD = _pattern(
    r"\b(?:iex|Invoke-Expression)\s{0,5}[(\"'$&][^\n]{0,80}?"
    r"(?:\.DownloadString|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b)",
    r"(?:Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|\.DownloadString)[^\n|]{0,200}"
    r"\|\s{0,3}(?:iex|Invoke-Expression)\b",
    flags=re.IGNORECASE,
)

_INPUT_WORDS = ("$_", "${", "$http_", "php://input")
_RUN_WORDS = tuple(
    name + gap for gap in ("(", " (")
    for name in ("eval", "assert", "system", "passthru", "exec", "popen", "proc_open")
)
_DECODE_WORDS = ("base64_decode", "gzinflate", "gzuncompress", "gzdecode", "str_rot13", "strrev",
                 "hex2bin", "convert_uudecode", "urldecode", "pack")

_CHECKS = (
    # The markers of well-known web shells
    _Check("mal-known-web-shell", frozenset({PHP}),
           (("filesman", "c99sh", "r57shell", "b374k", "p0wny"),),
           _pattern(r"\bFilesMan\b", r"\bc99sh(?:_\w|ell)", r"\br57shell\b", r"\bb374k\b",
                    r"\bp0wny", flags=re.IGNORECASE)),
    # Runs what a visitor sends
    _Check("mal-web-shell", frozenset({PHP}), (_INPUT_WORDS,), _pattern(
        rf"{_INPUT}{_INDEX}{{1,3}}\s{{0,3}}\(\s{{0,5}}[@$]", flags=re.IGNORECASE)),
    _Check("mal-web-shell", frozenset({PHP}), (_INPUT_WORDS, (*_RUN_WORDS, "array_map",
           "call_user_func", "register_shutdown_function", "`", "file_put_contents")), _pattern(
        rf"{_NOT_METHOD}(?:eval|{_COMMAND})\s{{0,5}}\(\s{{0,5}}{_CLOSING_TAG}{_DECODE}{{0,8}}{_INPUT}",
        rf"{_NOT_METHOD}assert\s{{0,5}}\(\s{{0,5}}{_DECODE}{{0,8}}{_INPUT}{_INDEX}?[\s)]{{0,10}};",
        rf"{_NOT_METHOD}(?:array_map|call_user_func(?:_array)?|register_shutdown_function)"
        rf"\s{{0,5}}\(\s{{0,5}}@?{_INPUT}",
        rf"{_NOT_METHOD}(?:array_map|call_user_func(?:_array)?)\s{{0,5}}\(\s{{0,5}}"
        rf"[\"'](?:assert|{_COMMAND})[\"']\s{{0,5}},[^;\n]{{0,60}}?{_INPUT}",
        rf"(?:=|echo|print|\(|;|@)\s{{0,5}}`\s{{0,5}}\{{?{_INPUT}{_INDEX}",
        rf"{_NOT_METHOD}file_put_contents\s{{0,5}}\(\s{{0,5}}@?{_INPUT}{_INDEX}\s{{0,5}},"
        rf"\s{{0,5}}{_DECODE}{{0,8}}{_INPUT}",
        flags=re.IGNORECASE)),
    _Check("mal-web-shell", frozenset({PHP}), (_INPUT_WORDS, _RUN_WORDS), _pattern(
        rf"\$(\w{{1,40}})\s{{0,5}}=\s{{0,5}}{_DECODE}{{0,8}}{_INPUT}{_INDEX}?[\s)]{{0,10}};"
        rf"[\s\S]{{0,400}}?{_NOT_METHOD}(?:eval|{_COMMAND})\s{{0,5}}\(\s{{0,5}}{_DECODE}{{0,8}}"
        rf"\$\1\s{{0,5}}[);.,]", flags=re.IGNORECASE), is_sure=False),
    # Decoded and then run
    _Check("mal-hidden-code", frozenset({PHP}), (("eval", "assert", "create_function"),
           _DECODE_WORDS), _pattern(
        rf"{_NOT_METHOD}(?:eval|assert)\s{{0,5}}\(\s{{0,5}}{_CLOSING_TAG}[@(\s]{{0,5}}{_DECODERS}\s{{0,5}}\(",
        rf"{_NOT_METHOD}create_function\s{{0,5}}\([^,\n]{{0,40}},\s{{0,5}}[@(\s]{{0,5}}{_DECODERS}\s{{0,5}}\(",
        rf"\$(\w{{1,40}})\s{{0,5}}=\s{{0,5}}[@(\s]{{0,5}}{_DECODERS}\s{{0,5}}\({_DECODE}{{0,8}}\s{{0,5}}"
        rf"[\"'][\w+/=\\\s]{{60,}}[\"'][\s)]{{0,20}};\s{{0,20}}@?eval\s{{0,5}}\("
        rf"\s{{0,5}}{_CLOSING_TAG}\$\1\b",
        flags=re.IGNORECASE)),
    _Check("mal-hidden-code", frozenset({PHP}), (("eval",), ("eval($", "eval( $", "eval ($",
           "eval (\"\\", "eval(\"\\", "eval( \"\\", "eval ( $")), _pattern(
        rf"{_NOT_METHOD}eval\s{{0,5}}\(\s{{0,5}}\$\w{{1,40}}\s{{0,3}}\(\s{{0,5}}\$\w{{1,40}}\s{{0,3}}\(",
        rf"{_NOT_METHOD}eval\s{{0,5}}\(\s{{0,5}}\"(?:\\x[0-9a-f]{{2}}|\\[0-7]{{2,3}}){{4}}",
        flags=re.IGNORECASE)),
    _Check("mal-hidden-code", frozenset({PHP}), (("preg_replace",), ("$_", "'eval", '"eval',
           "'\\x", '"\\x')), _pattern(
        rf"{_NOT_METHOD}preg_replace\s{{0,5}}\(\s{{0,5}}([\"'])([/#~|])[^\n]{{1,100}}?\2[a-z]{{0,8}}e[a-z]{{0,8}}\1"
        rf"\s{{0,5}},\s{{0,5}}(?:@?{_INPUT}|[\"'](?:\\x|eval\b))",
        flags=re.IGNORECASE)),
    _Check("mal-hidden-code", frozenset({SCRIPT}), (("atob", "unescape", "decodeuricomponent",
           "fromcharcode", "buffer.from"), ("eval(", "eval (", "eval)", "Function(", "Function (")),
           _pattern(
        _JS_EVAL + _JS_DECODE, _JS_FUNCTION + _JS_DECODE)),
    _Check("mal-hidden-code", frozenset({PYTHON}), (("exec", "eval", "__import__"), ("decode",
           "unhexlify", "fromhex", "marshal", "decompress")), _pattern(
        _PY_RUN + r"(?:__import__\s{0,3}\(\s{0,3}[\"']\w{1,20}[\"']\s{0,3}\)\.|\w{1,30}\.){0,3}"
        r"(?:b64decode|b32decode|b16decode|b85decode|a85decode|urlsafe_b64decode|unhexlify"
        r"|fromhex|(?<=marshal\.)loads|(?<=[\"']marshal[\"']\)\.)loads"
        r"|(?<=zlib\.)decompress|(?<=[\"']zlib[\"']\)\.)decompress)\s{0,3}\(",
        r"__import__\(\s{0,3}[\"']zlib[\"']\s{0,3}\)\.decompress\(\s{0,3}"
        r"__import__\(\s{0,3}[\"']base64[\"']")),
    _Check("mal-hidden-code", _CODE, (("base64 -", "base64  -"),), _pattern(
        r"\bbase64\s{1,5}(?:-d|-D|--decode)\b[^\n|;&]{0,80}\|\s{0,5}" + _INTO_SHELL)),
    _Check("mal-hidden-code", _CODE, (("powershell", "pwsh"), (" -e",)), _pattern(
        r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,200}?\s-e(?:c|nc|ncodedcommand)?\s{1,5}"
        r"[\"']?[A-Za-z0-9+/]{60}", flags=re.IGNORECASE)),
    _Check("mal-hidden-name", frozenset({PHP, SCRIPT, PYTHON}), (("\\x", "\\1", "'.'", "' . '", '"."',
           '" . "', "'+'", "' + '", '"+"', '" + "', "chr("),), _spelled,
           is_sure=False),
    # Downloaded and then run
    _Check("mal-remote-code", frozenset({PHP}), (("'http", '"http', "'ftp:", '"ftp:'),
           ("eval(", "assert(", "include '", 'include "', "include(", "include_once", "require '",
            'require "', "require(", "require_once")), _pattern(
        rf"{_NOT_METHOD}(?:eval|assert)\s{{0,5}}\(\s{{0,5}}{_CLOSING_TAG}{_DECODE}{{0,8}}"
        r"(?:file_get_contents|fopen|curl_init)\s{0,5}\(\s{0,5}[\"'](?:https?|ftp)://",
        r"(?<![\w>:$])(?:include|require)(?:_once)?\s{0,5}\(?\s{0,5}[\"'](?:https?|ftp)://",
        flags=re.IGNORECASE)),
    _Check("mal-remote-code", frozenset({PYTHON}), (("urlopen", "requests.", "httpx."),
           ("exec(", "eval(", "exec (", "eval (")), _pattern(
        _PY_RUN + r"(?:(?:urllib\.request\.|urllib2\.|request\.)?urlopen|(?:requests|httpx)\.\w{3,7})\s{0,3}\(")),
    _Check("mal-remote-code", frozenset({SCRIPT}), (("eval(", "eval (", "eval)"), ("fetch", "axios",
           "request", "got")), _pattern(
        _JS_EVAL + r"(?:await\s{1,5}|\(\s{0,5}){0,4}(?:fetch|axios|got|request)\b\s{0,3}[.(]",
        r"\bfetch\s{0,3}\([^)\n]{1,300}\)[^;]{0,200}?\.then\(\s{0,5}(?:eval\s{0,3}\)|[^\n]{0,60}?"
        + _JS_EVAL + ")")),
    _Check("mal-remote-code", frozenset({SCRIPT}), (("axios", "fetch", "request", "https.get"),
           ("eval(", "eval (", "eval)", "Function(", "Function (")), _near(
        rf"(?:{_JS_EVAL}|{_JS_FUNCTION})(?:\w{{1,30}}\.){{1,3}}(?:data|body|text|cookie|message)\b",
        r"\b(?:axios|fetch|request|https?\.get)\b\s{0,3}[.(]", 600), is_sure=False),
    _Check("mal-remote-code", _CODE | {CONFIG}, (("curl", "wget"),), _pattern(
        rf"\b(?:curl|wget)\b[^\n|;&]{{0,300}}?\bhttps?://(?:{_BARE_ADDRESS}|{_PASTES}|{_THROWAWAY})[:/]?"
        rf"[^\n|;&]{{0,200}}+(?:\|\s{{0,5}}{_INTO_SHELL}|(?:;|&&)\s{{0,5}}(?:chmod\s{{1,5}}[+\d]|{_INTO_SHELL}))",
        rf"\$\(\s{{0,5}}(?:curl|wget)\b[^\n)]{{0,300}}?\bhttps?://(?:{_BARE_ADDRESS}|{_PASTES}|{_THROWAWAY})")),
    _Check("mal-remote-code", frozenset({POWERSHELL, SHELL, PHP, PYTHON, SCRIPT}),
           (("downloadstring", "invoke-webrequest", "invoke-restmethod", "iwr", "irm"),
            ("iex", "invoke-expression")),
           _powershell_download, is_sure=False),
    # Opens a door to another computer
    _Check("mal-reverse-shell", _CODE | {CONFIG}, (("/dev/tcp/", "mkfifo", " nc ", "|nc ", "ncat ",
           "netcat ", '"nc '), ("/bin/", "sh -i", "<>", "cmd", "powershell")), _pattern(
        r"\b(?:ba|z|k)?sh\s{1,5}-i\b[^\n]{0,30}?/dev/tcp/",
        r"\bexec\s{1,5}\d{1,3}<>\s{0,3}/dev/tcp/[^\n]{1,200}?\b(?:ba)?sh\b",
        r"(?<![\w.-])(?:nc|ncat|netcat)(?:\.\w{1,15})?\s[^\n|;]{0,80}?-\w{0,4}[ec]\s{1,3}[\"']?"
        r"(?:/bin/|/usr/bin/|cmd|powershell)",
        r"\bmkfifo\b[^\n]{1,200}?\bsh\s{1,5}-i\b[^\n]{1,80}?\|\s{0,5}(?:nc|ncat|netcat)\b")),
    _Check("mal-reverse-shell", frozenset({PYTHON, SHELL}), (("dup2",), ("/bin/", "pty")), _near(
        r"\bdup2\(\s{0,3}\w{1,20}\.fileno\(\)\s{0,3},\s{0,3}0\s{0,3}\)",
        r"/bin/(?:ba|z|da)?sh|pty\.spawn", 400)),
    _Check("mal-reverse-shell", frozenset({PHP}), (("fsockopen",), ("sh -i",)), _near(
        r"\bfsockopen\s{0,3}\(", r"/bin/(?:ba)?sh\s{1,3}-i|\bsh\s{1,3}-i\s{0,3}<&", 800)),
    # Sends secrets away
    _Check("mal-sends-secrets", frozenset({SCRIPT}), (("process.env",), ("stringify",)), _near(
        r"JSON\.stringify\(\s{0,3}(?:\{\s{0,3}\.\.\.\s{0,3})?process\.env\s{0,3}[,)}]",
        r"\b(?:fetch|axios(?:\.\w{1,10})?|https?\.request|request(?:\.post)?|sendBeacon)\s{0,3}\(", 400)),
    _Check("mal-sends-secrets", frozenset({PYTHON}), (("os.environ",), ("requests.", "httpx.", "urlopen")), _pattern(
        r"\b(?:requests|httpx)\.(?:post|put|get)\([^)\n]{1,200}?\bos\.environ\b(?!\s{0,3}(?:\[|\.get))",
        r"\burlopen\([^)\n]{1,200}?\bos\.environ\b(?!\s{0,3}(?:\[|\.get))")),
    _Check("mal-sends-secrets", _CODE | {CONFIG}, (("curl", "wget", "nc "),
           ("`env", "(env", "( env", "printenv", "env |", "env|", ".ssh/id_", ".aws/cred", ".npmrc", ".git-cred", ".pypirc",
           "/etc/shadow", ".docker/config", ".kube/config")), _pattern(
        r"\b(?:curl|wget)\b[^\n|;]{0,300}?(?:\$\(\s{0,3}|`)(?:env|printenv)\b(?!\s{1,3}[A-Z\w-])",
        rf"\b(?:curl|wget)\b[^\n|;]{{0,300}}?(?:@|-T\s{{1,3}}|--post-file[= ]|cat\s{{1,3}})[\w~$/{{}}]{{0,60}}{_KEY_FILES}",
        r"(?<![\w./-])(?:env|printenv)\s{0,3}\|[^\n;]{0,60}?\b(?:curl|nc|ncat)\s",
        rf"\bcat\s{{1,3}}[\w~$/{{}}]{{0,60}}{_KEY_FILES}[^\n|;]{{0,40}}\|[^\n;]{{0,60}}?\b(?:curl|nc|ncat)\s")),
    _Check("mal-sends-secrets", frozenset({PHP}), (("api.telegram.org/bot", "/api/webhooks/"),), _near(
        r"\$_(?:POST|REQUEST)\s{0,3}\[\s{0,3}[\"']\w{0,20}(?:pass|pwd|cvv|card|pin)\w{0,20}[\"']\s{0,3}\]",
        r"api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks/", 3000, re.IGNORECASE)),
    _Check("mal-sends-secrets", frozenset({PHP}), (("'pwd'", '"pwd"'),), _near(
        r"\$_POST\s{0,3}\[\s{0,3}[\"']pwd[\"']\s{0,3}\]",
        r"\b(?:wp_remote_(?:post|get)|curl_init|file_put_contents|fwrite|mail)\s{0,3}\(", 500),
        is_sure=False),
    _Check("mal-throwaway-address", _CODE, (("webhook.site", "oast", "burpcollaborator",
           "pipedream", "requestbin"),), _pattern(rf"\bhttps?://{_THROWAWAY}\b"), is_sure=False),
    # Uses the computer of someone else
    _Check("mal-crypto-miner", _CODE | {CONFIG}, (("stratum+", "coinhive", "coin-hive",
           "cryptoloot", "crypto-loot", "coinimp", "webminepool", "xmrig"),), _pattern(
        r"\bstratum\+(?:tcp|ssl|tls|udp)://",
        r"\bCoinHive\.(?:Anonymous|User|Token)\b",
        r"\b(?:coinhive|coin-hive|cryptoloot|crypto-loot|coinimp|webminepool)\.com/[\w./-]{0,60}\.js\b",
        r"\bxmrig\b[^\n]{0,200}?\s(?:-o|--url|--donate-level)\b", flags=re.IGNORECASE)),
    # WordPress: a user that the list of users leaves out
    _Check("mal-hidden-admin", frozenset({PHP}), (("pre_user_query",),), _near(
        r"\buser_login\s{0,3}(?:!=|<>)", r"\bpre_user_query\b", 2000), is_sure=False),
    # Apache told to run pictures
    _Check("mal-php-in-image", frozenset({CONFIG}), (("addtype", "addhandler"),), _pattern(
        r"\bAdd(?:Type|Handler)\s{1,5}\S{0,60}php\S{0,20}[^\n]{0,100}?\.(?:jpe?g|png|gif|ico|css|txt)\b",
        flags=re.IGNORECASE)),
    _Check("mal-out-of-sight", frozenset({SCRIPT, PHP, PYTHON}), ((" " * 150, "\t" * 20),), _pattern(
        r"(?:[;,{})][ \t]{150,}|[;,{})]\t{20,})(?=\S)[^\n]{0,2000}?\b(?:eval|require|Function|import|exec|global|atob"
        r"|base64_decode|fromCharCode)\b")),
)

# Install scripts

_HOOKS = ("preinstall", "install", "postinstall",
          "pre-install-cmd", "post-install-cmd", "post-update-cmd", "post-autoload-dump")
_FETCHES = re.compile(
    r"(?i)\b(?:curl|wget|bitsadmin|certutil|invoke-webrequest|iwr|irm|downloadstring)\b"
    r"|/dev/tcp/|\bbase64\s+(?:-d|--decode)|\b(?:node|php|python3?)\s+-[ecr]\b[^\n]{0,500}"
    r"(?:https?:|child_process|atob|Buffer\.from|base64)"
)
_PIPED = re.compile(rf"\|\s{{0,5}}{_INTO_SHELL}")
_DOWNLOADS = re.compile(r"\b(?:urlopen|urlretrieve|requests\.(?:get|post)|httpx\.\w{3,6}|b64decode)\s?\(")
# Many setup files ask git for the version, which says nothing about a download.
_RUNS = re.compile(
    r"(?:(?<![\w.])exec|\bos\.(?:system|popen)|\bsubprocess\.\w{3,12}|\bPopen)\("
    r"(?!\s{0,20}\[?\s{0,20}[\"'](?:git|hg|svn)\b)"
)
_PTH_CODE = re.compile(
    r"(?m)^import\s[^\n]{0,1000}?(?:\bexec\(|\bsubprocess\b|\bbase64\b|\burlopen\b|\bos\.system\b)"
)


def _install_scripts(text: str, lowered: str) -> Iterator[Suspicion]:
    """Commands that run by themselves when someone installs the package."""
    if not any(f'"{hook}"' in lowered for hook in _HOOKS):
        return
    try:
        scripts = json.loads(text)["scripts"]
        entries = [(hook, scripts[hook]) for hook in _HOOKS if hook in scripts]
    except (ValueError, KeyError, TypeError, RecursionError):
        return
    for hook, value in entries:
        commands = value if isinstance(value, list) else [value]
        command = "\n".join(part for part in commands if isinstance(part, str))
        if _FETCHES.search(command):
            start = max(0, text.find(f'"{hook}"', max(0, text.find('"scripts"'))))
            yield Suspicion("mal-install-script", start, bool(_PIPED.search(command)),
                            hook + re.sub(r"\s+", "", command))


# Text that is not what it seems

_SCRAMBLED = re.compile(r"\b(?:var|let|const|function)\s{1,5}_0x[0-9a-f]{4,8}\b")
# Long runs of characters without a shape. Emoji use one or a few of them.
_INVISIBLE = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{8}|[\U000e0000-\U000e007f]{12}")
# Only the ones that start text from right to left. They are normal next to Hebrew
# or Arabic letters.
_REORDERED = re.compile(
    "[\u202b\u202e\u2067](?![^\n]{0,20}[\u0590-\u08ff])"
)
