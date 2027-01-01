"""Follow user input through PHP code, and report where it becomes dangerous.

The code is read once from start to end. Each value carries a set of flags that
say what it is still dangerous for. Request data starts with all of them, and
functions such as htmlspecialchars take some away. This stays inside one
function: calls to the project's own functions are not followed.
"""

import re
from collections.abc import Iterator

from leaktrail.detectors.php import lexer
from leaktrail.detectors.php.lexer import (
    CAST, MAX_DEPTH, NAME, NUMBER, PAGE, STRING, SYMBOL, TEXT, VARIABLE, Token, TooDeep,
)

# What a value is dangerous for.
SQL, HTML, SHELL, PATH, URL, CODE = (1 << n for n in range(6))
QUERY = 1 << 24  # LDAP and XPath
DANGERS = SQL | HTML | SHELL | PATH | URL | CODE | QUERY
# Other facts about a value.
SURE = 1 << 6  # nothing seems to have checked it
RANDOM = 1 << 7  # made with a predictable random function
PASSWORD = 1 << 8  # comes from something named like a password
SQL_TEXT = 1 << 9  # contains the start of an SQL command
FIXED_HOST = 1 << 10  # starts with a complete host, so only the rest can vary
FIXED_PATH = 1 << 11  # starts with a path on the same site
LOCATION = 1 << 12  # starts with the name of the header that redirects
UPLOAD = 1 << 13  # an entry of $_FILES, of which only some parts are user input
INPUT_STREAM = 1 << 14  # the address of the request body
FIXED = FIXED_HOST | FIXED_PATH
LEADING = 1 << 19  # user input comes first, so it can be a whole address
WEB = 1 << 20  # starts with http://, but the host is not complete
ORIGIN_HEADER = 1 << 23  # starts with the header that lets other sites read the page
XPATH = 1 << 25  # starts like a search in XML
# Only true for the start of a value.
STARTS = FIXED | LOCATION | LEADING | WEB | ORIGIN_HEADER | XPATH
INPUT = DANGERS | SURE | LEADING
STRONG_RANDOM = 1 << 15  # also made with a safe random function
EITHER_RANDOM = RANDOM | STRONG_RANDOM
URL_ENCODED = 1 << 16  # decoding it would bring the dangers back
HTML_ENCODED = 1 << 17
IDENTIFIER = 1 << 18  # escaped as an SQL name, which is not safe inside '...'
SQL_ESCAPED = 1 << 21  # escaped as SQL text, which is only safe inside quotes
JSON = 1 << 22  # can still contain HTML tags
MAC = 1 << 26  # a signature that proves who sent a message
WHOLE = 1 << 27  # everything that was sent, and not fields chosen by name
UPLOAD_NAME = 1 << 28  # contains the name that the visitor gave to an upload
EVERYTHING = (1 << 29) - 1

# Functions that only write a signature in another way.
_SIGNATURE_TEXTS = frozenset(("base64_encode", "bin2hex", "strtolower", "strtoupper", "trim"))
# Methods of Laravel that save all the fields they are given.
_FILLING = frozenset("create fill forcefill forcecreate update firstorcreate".split())
# Called to find out what kind of file was uploaded.
_TYPE_CHECKS = frozenset(
    "pathinfo wp_check_filetype wp_check_filetype_and_ext finfo_file mime_content_type "
    "getimagesize exif_imagetype in_array preg_match str_ends_with strrchr".split()
)
_SHOWS_ERRORS = frozenset(("wp_debug", "wp_debug_display", "display_errors"))
_REQUEST_VARIABLES = frozenset(("_GET", "_POST", "_REQUEST", "_COOKIE"))
_SERVER_KEYS = {
    "REQUEST_URI": INPUT & ~URL,  # always starts with a slash
    "PHP_SELF": INPUT & ~URL,
    "PATH_INFO": INPUT & ~URL,
    "QUERY_STRING": INPUT,
    "HTTP_HOST": INPUT & ~URL,  # normal in redirects to https
}
_REQUEST_FUNCTIONS = frozenset(
    "request filter_input get_query_var getallheaders apache_request_headers".split()
)
_REQUEST_METHODS = frozenset("input query get post cookie header all".split())
_REQUEST_PARTS = frozenset("query request cookies headers".split())
_REQUEST_OBJECT = re.compile(r"(?i)^(?:request|req|input)$")
_DATABASE = re.compile(r"(?i)(?:db|dbh|pdo|conn|connection|sqli|database)$")
_PASSWORD_NAME = re.compile(r"(?i)(?:password|passwd|passphrase|pwd|(?:^|_)pass)\d?$")
_SECRET_NAME = re.compile(
    r"(?i)(?:token|secret|passw(?:or)?d|passphrase|pwd|nonce|salt|otp|csrf|"
    r"api_?key|session_?id|reset_?(?:code|key))\d?$"
)
_SQL_START = re.compile(
    r"(?i)[\s(]{0,50}(?:select|insert\s{1,9}(?:ignore\s{1,9})?into|update|"
    r"delete\s{1,9}from|replace\s{1,9}into|alter|drop|create|call|with)\s"
)
_HOST_START = re.compile(r"(?i)https?://[^/?#%\s]{1,253}[/?#]")
_PATH_START = re.compile(r"/[^/\\%]|[\w.-]{1,99}[/?#]|[?#]")
_LOCATION_HEADER = re.compile(r"(?i)\s{0,9}(?:location|refresh)\s{0,9}:\s{0,9}")
_ORIGIN_HEADER = re.compile(r"(?i)\s{0,9}access-control-allow-origin\s{0,9}:")
_PLAIN_HEADER = re.compile(r"(?i)\s*content-type\s*:\s*(?:text/(?:plain|csv)|application/octet-stream)")
_XPATH_START = re.compile(r"\s{0,9}(?:[a-z]{1,20}\()?\.?//?[\w*:-]{1,50}[\[/]")
_WEAK_CIPHER = re.compile(r"(?i)^(?:des[3x]?|rc2|rc4|bf)\b|-ecb$")
_WEB_START = re.compile(r"(?i)(?:https?|ftp)://")
_LINK_START = re.compile(r"(?i)[\s\"'](?:href|action|formaction)\s{0,5}=\s{0,5}\\?[\"']?$")
_SCRIPT_TAG = re.compile(r"(?i)<(/?)script\b")
_JSON_HEADER = re.compile(r"(?i)\s*content-type\s*:\s*(?:application|text)/(?:\w+\+)?(?:json|javascript)")
_QUOTE = re.compile(r"[\"'`]")
_TEXT_FORMAT = re.compile(r"%[^%a-zA-Z]{0,20}s")

# Functions whose result still contains their input.
_PASSING = frozenset(
    "trim ltrim rtrim chop strtolower strtoupper ucfirst ucwords lcfirst nl2br "
    "sprintf vsprintf implode join explode substr mb_substr mb_strtolower "
    "mb_strtoupper strval stripslashes urldecode rawurldecode base64_decode "
    "html_entity_decode htmlspecialchars_decode json_decode utf8_encode utf8_decode "
    "iconv mb_convert_encoding strrev str_pad str_repeat wordwrap array_merge "
    "array_values array_filter array_map array_unique array_reverse array_slice "
    "array_shift array_pop current reset end array compact list wp_unslash "
    "stripslashes_deep strstr strrchr chunk_split".split()
)
# Often used to clean a value, but not always enough.
_CLEANING = frozenset(
    "str_replace str_ireplace preg_replace preg_replace_callback addslashes "
    "strip_tags strtr realpath escapeshellcmd sanitize_text_field parse_url".split()
)
# Their result still needs quotes around it in the query.
_QUOTE_NEEDED = frozenset(
    "mysqli_real_escape_string mysql_real_escape_string pg_escape_string "
    "sqlite_escape_string esc_sql real_escape_string escape_string "
    "escapestring".split()
)
_ENCODING = {
    **dict.fromkeys(_QUOTE_NEEDED, SQL_ESCAPED),
    **dict.fromkeys(("json_encode", "wp_json_encode"), JSON),
    **dict.fromkeys(("urlencode", "rawurlencode"), URL_ENCODED),
    **dict.fromkeys(
        ("htmlspecialchars", "htmlentities", "esc_html", "esc_attr"), HTML_ENCODED),
}
_DECODING = {
    **dict.fromkeys(("urldecode", "rawurldecode"), URL_ENCODED),
    **dict.fromkeys(("html_entity_decode", "htmlspecialchars_decode"), HTML_ENCODED),
}
_KEEPS_START = frozenset("trim ltrim rtrim sprintf vsprintf strval array".split())
# Functions that make a value safe for some uses.
_ESCAPING = {
    **dict.fromkeys(
        ("htmlspecialchars", "htmlentities", "esc_html", "esc_attr", "esc_textarea",
         "wp_kses", "wp_kses_post", "esc_js", "e", "h"), HTML),
    "json_encode": HTML,  # see _show for the cases where this is not enough
    "wp_json_encode": HTML,
    "esc_url": HTML,
    "urlencode": HTML | URL | PATH | SQL,
    "rawurlencode": HTML | URL | PATH | SQL,
    "http_build_query": HTML | URL | PATH | SQL,
    "escapeshellarg": SHELL,
    "basename": PATH,
    "ldap_escape": QUERY,
    "sanitize_file_name": PATH,
    **dict.fromkeys(
        ("mysqli_real_escape_string", "mysql_real_escape_string", "pg_escape_string",
         "pg_escape_literal", "sqlite_escape_string",
         "esc_sql", "real_escape_string", "escape_string", "escapestring", "quote"),
        SQL),
}
# A value passed to one of these was probably checked, so be less certain.
_CHECKING = frozenset(
    "in_array array_key_exists is_numeric is_int is_dir preg_match preg_match_all "
    "filter_var strpos stripos str_starts_with str_contains realpath "
    "ctype_digit ctype_alnum ctype_alpha ctype_xdigit".split()
)
_WEAK_RANDOM = frozenset("rand mt_rand uniqid lcg_value str_shuffle array_rand".split())
_STRONG_RANDOM = frozenset(
    "random_bytes random_int openssl_random_pseudo_bytes wp_generate_password".split()
)

_SQL_FUNCTIONS = {
    "mysql_query": 0, "mysql_unbuffered_query": 0, "mysqli_query": 1,
    "mysqli_multi_query": 1, "mysqli_real_query": 1, "mysqli_prepare": 1,
    "pg_query": None, "pg_send_query": None, "pg_prepare": None, "mssql_query": 0,
    "sqlsrv_query": 1, "sqlsrv_prepare": 1, "odbc_exec": 1, "oci_parse": 1,
}
# These names are also used for other things, so look for SQL or a database too.
_SQL_METHODS = frozenset(
    "query exec prepare multi_query real_query querysingle executequery "
    "executestatement createquery get_results get_row get_var get_col statement "
    "select insert update delete unprepared raw".split()
)
_RAW_SQL_METHODS = frozenset(
    "whereraw orwhereraw selectraw orderbyraw havingraw groupbyraw fromraw".split()
)
_SHELL_FUNCTIONS = frozenset("exec shell_exec system passthru popen proc_open".split())
_CODE_FUNCTIONS = frozenset(
    "eval assert create_function call_user_func call_user_func_array".split()
)
_FILE_FUNCTIONS = frozenset(
    "file_get_contents file_put_contents file readfile fopen unlink rmdir mkdir "
    "copy rename scandir opendir glob parse_ini_file show_source highlight_file "
    "simplexml_load_file move_uploaded_file".split()
)
# These also accept a web address in place of a file name.
_FETCHING = frozenset(
    "file_get_contents file readfile fopen copy simplexml_load_file".split()
)
_REQUEST_SENDING = frozenset(
    "curl_init fsockopen get_headers wp_remote_get wp_remote_post wp_remote_request "
    "wp_remote_head".split()
)
_LDAP_FUNCTIONS = frozenset("ldap_search ldap_list ldap_read".split())
_REDIRECTING = frozenset("wp_redirect redirect".split())
_PRINTING = frozenset("printf vprintf print_r die exit".split())
_INCLUDING = frozenset("include include_once require require_once".split())
_FAST_HASHES = frozenset("md5 sha1 crc32 hash".split())

# Words that are followed by a value, and are not one themselves.
_PLAIN_WORDS = frozenset(
    "return case throw yield new clone else do static public private protected "
    "var const default from extends implements global abstract final readonly "
    "namespace try finally".split()
)
_COMPARISONS = frozenset(
    "== != <> === !== < > <= >= <=> && || ! & | ^ << >>".split()
)
_ARITHMETIC = frozenset("+ - * / % ** ++ --".split())
_ASSIGNMENTS = frozenset("= .= ??= += -= *= /= %= &= |= ^= **= <<= >>=".split())
_CONDITIONAL = frozenset(") else && || and or ? : ??".split())
_CLOSING = {")": "(", "]": "[", "}": "{"}
_MAX_NAMES = 20


class _Scope:
    """The variables of one function."""

    def __init__(
        self, parent: "_Scope | None" = None, captured: frozenset[str] = frozenset()
    ) -> None:
        self.parent = parent  # only for functions inside another one
        self.captured = captured  # the outside variables that it can use
        self.values: dict[str, tuple[int, int]] = {}  # name: (flags, position)
        self.checked: set[str] = set()
        self.is_plain = False  # the response is not a web page
        self.checks_type = False  # looks at the type of a file

    def get(self, name: str) -> tuple[int, int] | None:
        scope = self
        while scope is not None:
            if (value := scope.values.get(name)) is not None:
                return value
            scope = scope._outside(name)
        return None

    def _outside(self, name: str) -> "_Scope | None":
        variable = name.partition("[")[0]
        if variable in self.captured or variable.startswith(("this->", "_")):
            return self.parent
        return None

    def is_checked(self, name: str) -> bool:
        scope = self
        while scope is not None:
            if name in scope.checked:
                return True
            scope = scope._outside(name)
        return False


class _Operand:
    """One value in an expression, such as $a['b']->c or f($x)."""

    __slots__ = ("flags", "keep", "variable", "names", "word", "start", "literal",
                 "before", "receiver", "is_member", "text")

    def __init__(self, start: int, flags: int = 0, before: str = "") -> None:
        self.start = start
        self.flags = flags
        self.keep = EVERYTHING
        self.variable = ""  # its name, if a value can be assigned to it
        self.names: list[str] = []  # names in a list that is being assigned to
        self.word = ""  # the last name in it, such as "b" in $a['b']
        self.literal: str | None = None
        self.before = before  # the token in front of it
        self.receiver = ""  # what comes before -> or ::
        self.is_member = False
        self.text = ""  # the text itself, for a text


class _Level:
    """One expression that is being read."""

    __slots__ = ("flags", "started", "pending", "keep", "targets", "statement",
                 "statement_start", "key", "quote", "tail",
                 "has_text", "compared_to")

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.flags = 0
        self.started = False
        self.quote = ""  # the quote inside the text that is still open
        self.tail = ""  # the end of the text before the next value
        self.has_text = False
        self.pending: _Operand | None = None
        self.compared_to: int | None = None  # the flags of what stands before ==
        self.keep = EVERYTHING  # what survives of the next value
        self.targets: list[tuple[_Operand, str, int]] = []
        self.statement = ""  # echo, print, include, ...
        self.statement_start = 0
        self.key: str | None = None  # the key in front of =>


class _Frame(_Level):
    """Everything between two brackets or quotes."""

    __slots__ = ("bracket", "operand", "call", "arguments", "names", "literals",
                 "filter", "is_safe", "each", "scope", "start", "is_parameters",
                 "declares", "is_curl_address", "captured", "is_captured",
                 "is_global", "replaced")

    def __init__(self, bracket: str, start: int, operand: _Operand | None = None) -> None:
        super().__init__()
        self.bracket = bracket
        self.start = start
        self.operand = operand
        self.call = ""  # the function or method, in lower case
        self.arguments: list[int] = []
        self.names: list[str] = []
        self.literals: list[str | None] = []  # each argument that is only a text
        self.filter = ""
        self.is_safe = False
        self.each: int | None = None
        self.scope: _Scope | None = None
        self.is_parameters = False
        self.declares = ""  # set between "function" and its body
        self.is_curl_address = False
        self.captured: list[str] = []  # the variables after "use"
        self.is_captured = False  # between the brackets after "use"
        self.is_global = False  # inside a "global $a, $b" statement
        # What this block replaced. It comes back when the block ends, because
        # the block may be skipped: (scope, name): (flags, position, was checked)
        self.replaced: dict[tuple[_Scope, str], tuple[int, int, bool]] = {}


def find(text: str) -> list[tuple[int, str, bool]]:
    """Return (position, rule id, whether it is certain) for each problem."""
    return _Reader().read(lexer.tokens(text))


class _Reader:
    def __init__(self) -> None:
        self.found: list[tuple[int, str, bool]] = []
        self.scope = self.file_scope = _Scope()
        self.in_script = False  # between <script> and </script>
        self.last_iv = -1  # where a variable named $iv was last used
        self.is_json = False  # the page was declared to be JSON or a script
        self.frames = [_Frame("{", 0)]
        self.open = {"(": 0, "[": 0, "{": 0, '"': 0, "`": 0}
        self.loop_variables: list[str] = []  # of the foreach that was just read
        self.last = self.before_last = Token(SYMBOL, ";", 0)

    def read(self, tokens: Iterator[Token]) -> list[tuple[int, str, bool]]:
        for token in tokens:
            kind, value, start = token
            if kind == SYMBOL:
                self._symbol(value, start)
            elif kind == PAGE:
                self._see_script(value)
            elif self.frames[-1].is_parameters:
                if kind == VARIABLE and self.frames[-1].is_captured:
                    self.frames[-2].captured.append(value)
            else:
                if kind == NAME:
                    self._name(value, start)
                elif kind == VARIABLE:
                    self._variable(value, start)
                elif kind == CAST:
                    self._flush()
                    self.frames[-1].keep &= EITHER_RANDOM
                else:
                    self._literal(kind, value, start)
            self.before_last, self.last = self.last, token
        while len(self.frames) > 1:
            self._close()
        self._end_expression()
        return self.found

    # Values

    def _new(self, start: int, flags: int = 0) -> _Operand:
        """Start a new value, after adding the one before it."""
        self._flush()
        frame = self.frames[-1]
        operand = _Operand(start, flags, self.last.value if self.last.kind not in (STRING, PAGE) else "")
        operand.keep = frame.keep
        frame.keep = EVERYTHING
        frame.pending = operand
        return operand

    def _variable(self, name: str, start: int) -> None:
        frame = self.frames[-1]
        if name == "iv":
            self.last_iv = start
        if self.last.value in ("->", "?->", "::") and self.last.kind == SYMBOL:
            if frame.pending:  # $object->$name
                frame.pending.variable = frame.pending.word = ""
                frame.pending.is_member = True
            return
        if frame.is_global:
            if (known := self.file_scope.get(name)) is not None:
                flags = known[0]
                if self.file_scope.is_checked(name):
                    flags &= ~SURE
                self.scope.values[name] = (flags, start)
            return
        if frame.each is not None:  # foreach (... as $key => $value)
            operand = _Operand(start)
            operand.variable = name
            self._assign(operand, frame.each & ~WHOLE, start)
            self.loop_variables = [*self.loop_variables[-1:], name]
            return
        operand = self._new(start)
        operand.variable = operand.word = name
        operand.flags = self._lookup(name)

    def _lookup(self, name: str) -> int:
        if (known := self.scope.get(name)) is not None:
            flags = known[0]
        elif name.partition("[")[0] in _REQUEST_VARIABLES:
            flags = INPUT
        elif name == "_FILES":
            flags = UPLOAD
        else:
            return 0
        return flags & ~SURE if self.scope.is_checked(name) else flags

    def _name(self, word: str, start: int) -> None:
        frame = self.frames[-1]
        lowered = word.lower()
        if self.last.kind == SYMBOL and self.last.value in ("->", "?->", "::"):
            self._member(word, start)
            return
        if frame.declares == "function":  # the name of the new function
            return
        if lowered in _INCLUDING or lowered in ("echo", "print"):
            self._flush()
            frame.flags, frame.started = 0, False
            frame.statement, frame.statement_start = lowered, start
            frame.quote, frame.has_text = "", False
            frame.tail = self.last.value[-100:] if self.last.kind == PAGE else ""
            return
        if lowered == "global":
            self._flush()
            frame.is_global = True
            return
        if lowered in ("function", "fn"):
            self._flush()
            frame.declares = lowered
            return
        if lowered == "as" and frame.call == "foreach":
            frame.each = self._end_expression()
            return
        if lowered in ("and", "or", "xor"):
            # These bind less tightly than an assignment.
            self._end_expression()
            return
        if lowered == "instanceof":
            self._drop(0)
            return
        if lowered in _PLAIN_WORDS:
            self._flush()
            return
        if lowered == "false":
            self._disabled(start)
        elif lowered == "true":
            self._enabled()
        if lowered.startswith(("filter_validate_", "filter_sanitize_")) or lowered in (
            "filter_default", "filter_unsafe_raw", "filter_callback"
        ):  # and not a flag, such as FILTER_FLAG_ALLOW_FRACTION
            frame.filter = lowered
        if lowered in ("libxml_noent", "libxml_dtdload"):
            self._report("php-xxe", start, 0)
        if lowered == "json_hex_tag":
            frame.is_safe = True
        if lowered == "curlopt_url":
            frame.is_curl_address = True
        operand = self._new(start)
        operand.word = word

    def _member(self, name: str, start: int) -> None:
        """Read the name after -> or ::."""
        operand = self.frames[-1].pending
        if operand is None:
            operand = self._new(start)
        if operand.word in _REQUEST_PARTS and _REQUEST_OBJECT.search(operand.receiver):
            operand.word = "request"  # $request->query->get("name")
        operand.receiver, operand.word = operand.word, name
        operand.flags &= ~WHOLE
        operand.is_member = True
        operand.start = start
        if operand.variable == "this":
            operand.variable = f"this->{name}"
            operand.flags = self._lookup(operand.variable)
        else:
            # The rest of the object, as in json_decode($input)->name.
            operand.variable = ""

    def _literal(self, kind: str, value: str, start: int) -> None:
        if kind == NUMBER:
            if value == "0":
                self._disabled(start)
            elif value == "1":
                self._enabled()
            self._new(start).literal = value
            return
        frame = self.frames[-1]
        self._flush()
        flags = 0
        if _SQL_START.match(value):
            flags |= SQL_TEXT
        if value.lower() == "php://input":
            flags |= INPUT_STREAM
        if not frame.started:
            header = _LOCATION_HEADER.match(value)
            if _ORIGIN_HEADER.match(value):
                flags |= ORIGIN_HEADER
            if _XPATH_START.match(value):
                flags |= XPATH
            rest = value[header.end() :] if header else value
            if header:
                flags |= LOCATION
            if _HOST_START.match(rest):
                flags |= FIXED_HOST
            elif _WEB_START.match(rest):
                flags |= WEB
            elif _PATH_START.match(rest):
                flags |= FIXED_PATH
        operand = self._new(start, flags)
        operand.text = value
        self._see_script(value)
        if kind == STRING:
            operand.literal = value
            if value == "0":
                self._disabled(start)
            elif value.lower() in ("1", "on"):
                self._enabled()

    def _flush(self) -> None:
        """Add the value that was just read to the expression."""
        frame = self.frames[-1]
        operand, frame.pending = frame.pending, None
        if operand is None:
            return
        flags = operand.flags
        if frame.compared_to is not None and operand.literal is None:
            # Two signatures made here are safe to compare.
            if (frame.compared_to ^ flags) & MAC and (
                operand.word.lower() not in ("null", "false", "true")
            ):
                other = flags if frame.compared_to & MAC else frame.compared_to
                self._report("php-unsafe-compare", operand.start, other)
            frame.compared_to = None
        if (operand.variable or operand.is_member) and _PASSWORD_NAME.search(operand.word):
            flags |= PASSWORD
        flags = self._in_context(frame, flags) & operand.keep
        if operand.text:
            frame.tail, frame.has_text = operand.text[-100:], True
            for quote in _QUOTE.findall(operand.text):
                frame.quote = _next_quote(frame.quote, quote)
        else:
            frame.tail = ""
        if frame.started:
            flags &= ~STARTS
        frame.flags |= flags
        frame.started = True
        if operand.variable and len(frame.names) < _MAX_NAMES:
            frame.names.append(operand.variable)

    def _in_context(self, frame: _Frame, flags: int) -> int:
        """Bring back a danger if the text around an escaped value allows it."""
        if flags & IDENTIFIER and frame.quote == "'":
            flags |= SQL
        if flags & SQL_ESCAPED and frame.has_text:
            if not frame.quote:
                flags |= SQL
            flags &= ~SQL_ESCAPED
        if flags & HTML_ENCODED and flags & URL and not flags & FIXED:
            # A link can start with javascript:, which needs no HTML at all.
            if frame.tail and _LINK_START.search(frame.tail):
                flags |= HTML
        if flags & JSON and self.in_script and (frame.has_text or frame.statement):
            flags &= ~JSON
        return flags

    def _see_script(self, text: str) -> None:
        for tag in _SCRIPT_TAG.finditer(text):
            self.in_script = not tag.group(1)

    def _drop(self, keep: int) -> None:
        """The values on both sides are only compared or calculated with."""
        frame = self.frames[-1]
        if frame.pending:
            frame.pending.keep &= keep
        self._flush()
        frame.keep &= keep

    # Symbols

    def _symbol(self, symbol: str, start: int) -> None:
        frame = self.frames[-1]
        if symbol in ("(", "[", "{"):
            self._open(symbol, start)
        elif symbol in _CLOSING:
            self._close_until(_CLOSING[symbol], symbol)
        elif symbol in ('"', "`"):
            if frame.bracket == symbol:
                self._close()
            else:
                self._push(_Frame(symbol, start, self._new(start)))
        elif frame.is_parameters:
            pass
        elif symbol == ";":
            self._end_expression()
            frame.declares = ""
            frame.is_global = False
        elif symbol == ",":
            self._end_argument(is_last=False)
        elif symbol in _ASSIGNMENTS:
            self._start_assignment(symbol)
        elif symbol == "=>":
            if frame.each is None:
                self._start_entry()
        elif symbol == "&" and frame.pending is None:
            pass  # a reference
        elif symbol in _COMPARISONS:
            left = frame.flags | (frame.pending.flags if frame.pending else 0)
            # A fixed text such as '' only asks whether there is a signature.
            is_fixed = frame.pending is not None and not left & MAC and (
                frame.pending.literal is not None
                or frame.pending.word.lower() in ("null", "false", "true"))
            self._drop(0)
            is_equality = symbol in ("==", "===", "!=", "!==", "<>")
            frame.compared_to = left if is_equality and not is_fixed else None
        elif symbol in _ARITHMETIC:
            self._drop(EITHER_RANDOM)
        elif symbol == "?":
            # Everything so far was only the condition.
            self._flush()
            frame.flags, frame.started = 0, False
        elif symbol in (":", "??", "?:"):
            self._flush()
            frame.flags, frame.started = _settle(frame.flags), False
        elif symbol not in ("->", "?->", "::"):
            self._flush()

    def _push(self, frame: _Frame) -> None:
        if len(self.frames) >= MAX_DEPTH:
            raise TooDeep
        self.frames.append(frame)
        self.open[frame.bracket] += 1

    def _open(self, bracket: str, start: int) -> None:
        frame = self.frames[-1]
        if bracket == "{":
            block = _Frame("{", start)
            if frame.declares:
                is_closure = frame.declares == "closure"
                self._flush()
                block.scope = self.scope
                self.scope = (
                    _Scope(self.scope, frozenset(frame.captured)) if is_closure
                    else _Scope()
                )
                frame.declares = ""
            else:
                self._end_expression()
                for name in self.loop_variables:
                    # They get their value inside the loop, so a new value
                    # there replaces it.
                    if (known := self.scope.values.get(name)) is not None:
                        self.scope.values[name] = (known[0], start)
            self.loop_variables = []
            self._push(block)
            return
        if bracket == "[":
            if frame.pending and frame.pending.literal is None:
                self._push(_Frame("[", start, frame.pending))
                frame.pending = None
            else:
                inner = _Frame("[", start, self._new(start))
                inner.call = "array"
                frame.pending = None
                self._push(inner)
            return
        if frame.declares in ("fn", "function") or (
            frame.declares and self.last.value.lower() == "use"
        ):
            inner = _Frame("(", start)
            inner.is_parameters = True
            inner.is_captured = self.last.value.lower() == "use"
            if inner.is_captured:
                frame.captured = []
            if frame.declares == "fn":
                frame.declares = ""
            elif self.last.value.lower() in ("function", "&"):
                frame.declares = "closure"
            elif frame.declares == "function":
                frame.declares = "named"
            frame.pending = None
            self._push(inner)
            return
        operand = frame.pending
        is_call = operand is not None and operand.literal is None and not operand.names
        if not is_call:
            operand = self._new(start)
        inner = _Frame("(", start, operand)
        if is_call:
            is_new = self.before_last.value == "new" and self.before_last.kind == NAME
            is_function = operand.word and not operand.variable
            if is_new:
                inner.call = "new"
            elif operand.is_member:
                inner.call = operand.word.lower()
            elif is_function:
                inner.call = operand.word.lower()
            if (operand.variable or not operand.word) and operand.flags & CODE:
                # The name of the function comes from the user.
                self._report("php-code-injection", operand.start, operand.flags)
        frame.pending = None
        self._push(inner)

    def _close_until(self, bracket: str, symbol: str) -> None:
        """Close a bracket, along with any inside it that were left open."""
        if bracket == "{" and self.open["{"] == 0 or not self.open[bracket]:
            return
        # A bracket inside a string never closes one outside it.
        while self.frames[-1].bracket != bracket:
            if self.frames[-1].bracket in ('"', "`"):
                return
            self._close()
        self._close()

    def _close(self) -> None:
        frame = self.frames[-1]
        if frame.is_parameters:
            frame.reset()
        elif frame.bracket != "{" and not (frame.bracket == "(" and frame.each is not None):
            self._end_argument(is_last=True)
        else:
            self._end_expression()
        self.frames.pop()
        self.open[frame.bracket] -= 1
        outer = self.frames[-1]
        operand = frame.operand
        if frame.bracket == "{":
            for (scope, name), (flags, start, was_checked) in frame.replaced.items():
                new = scope.values.get(name, (0, 0))
                scope.values[name] = (flags | new[0], start)
                if was_checked:
                    scope.checked.add(name)
            if frame.scope is not None:
                self.scope = frame.scope
            return
        if operand is None:
            return
        outer.pending = operand
        if frame.bracket == "[" and frame.call != "array":
            self._index(frame, operand, outer)
        elif frame.bracket in ('"', "`"):
            operand.flags = frame.arguments[0]
            self._hand_over_names(frame, outer)
            if frame.bracket == "`":
                self._check(SHELL, "php-command-injection", operand.start, operand.flags)
                operand.flags = 0
        elif frame.bracket == "[" or not frame.call and not operand.word:
            for flags in frame.arguments:
                operand.flags |= flags
            operand.names = frame.names if frame.bracket == "[" else []
            self._hand_over_names(frame, outer)
        else:
            self._call(frame, operand, outer)

    def _index(self, frame: _Frame, operand: _Operand, outer: _Frame) -> None:
        """Finish $value[key]. The key chooses a value, but is not part of it."""
        key = frame.literals[0] if len(frame.literals) == 1 else None
        if key is None and frame.operand and frame.names == [] and self.last.kind == NAME:
            key = self.last.value
        operand.flags |= frame.arguments[0] & EITHER_RANDOM if frame.arguments else 0
        if outer.call == "isset":
            # isset($allowed[$choice]) looks the choice up in a list.
            self.scope.checked.update(frame.names)
        operand.literal = None
        operand.flags &= ~WHOLE
        if operand.variable == "_SERVER":
            name = (key or "").upper()
            default = INPUT if name.startswith("HTTP_") else 0
            operand.flags |= _SERVER_KEYS.get(name, default)
        elif operand.variable == "_FILES":
            pass  # the first key is the name of the form field
        elif operand.flags & UPLOAD and key in ("name", "full_path", "type"):
            operand.flags = operand.flags & ~UPLOAD | INPUT | (
                0 if key == "type" else UPLOAD_NAME)
        elif operand.flags & UPLOAD and key in ("tmp_name", "size", "error"):
            operand.flags = 0
        if operand.variable and key is not None and "[" not in operand.variable:
            whole, operand.variable = operand.variable, f"{operand.variable}[{key[:99]}]"
            known = self.scope.get(operand.variable)
            if known is not None:
                operand.flags = known[0] | operand.flags & EITHER_RANDOM
            if self.scope.is_checked(operand.variable) or self.scope.is_checked(whole):
                operand.flags &= ~SURE
        if key is not None:
            operand.word = key

    def _hand_over_names(self, frame: _Frame, outer: _Frame) -> None:
        room = _MAX_NAMES - len(outer.names)
        if room > 0:
            outer.names.extend(frame.names[:room])

    # Expressions

    def _start_assignment(self, symbol: str) -> None:
        frame = self.frames[-1]
        operand, frame.pending = frame.pending, None
        if operand is None:
            return
        frame.targets.append((operand, symbol, frame.flags))
        frame.flags, frame.started, frame.keep = 0, False, EVERYTHING
        if len(frame.targets) > MAX_DEPTH:
            raise TooDeep

    def _start_entry(self) -> None:
        """Read the key in front of =>."""
        frame = self.frames[-1]
        operand, frame.pending = frame.pending, None
        frame.key = None
        if operand is not None:
            frame.key = operand.word if operand.literal is None else operand.literal
        frame.flags, frame.started, frame.keep = 0, False, EVERYTHING

    def _end_expression(self) -> int:
        """Finish an expression, and return the flags of its value."""
        frame = self.frames[-1]
        self._flush()
        flags = frame.flags
        for operand, symbol, before in reversed(frame.targets):
            if symbol not in ("=", ".=", "??="):
                flags &= EITHER_RANDOM
            is_kept = symbol != "="
            self._assign(operand, flags, operand.start, is_kept)
            flags |= before
        if frame.key is not None:
            if _is_weak_secret(frame.key, flags):
                self._report("php-weak-random", self.last.start, 0)
            if frame.key.lower() == "curlopt_url":
                self._check(URL, "php-ssrf", self.last.start, flags)
        if frame.statement in ("echo", "print"):
            self._show(frame.statement_start, flags)
        elif frame.statement:
            self._check(PATH, "php-file-inclusion", frame.statement_start, flags)
        frame.reset()
        return flags

    def _end_argument(self, is_last: bool) -> None:
        frame = self.frames[-1]
        operand = frame.pending
        literal = None
        if operand is not None and not frame.started:
            literal = operand.literal
        statement, start = frame.statement, frame.statement_start
        flags = self._end_expression()
        if frame.bracket == "{":
            if statement == "echo":  # echo $a, $b;
                frame.statement, frame.statement_start = statement, start
            return
        if is_last and not frame.arguments or len(frame.arguments) < 10:
            frame.arguments.append(flags)
            frame.literals.append(literal)
        else:  # a long list
            frame.arguments[-1] |= flags & ~STARTS

    def _assign(
        self, operand: _Operand, flags: int, start: int, is_kept: bool = False
    ) -> None:
        if _is_weak_secret(operand.word, flags):
            self._report("php-weak-random", operand.start, 0)
        flags &= ~(PASSWORD | LOCATION | ORIGIN_HEADER | XPATH)
        names = operand.names or ([operand.variable] if operand.variable else [])
        for name in names:
            known = self.scope.get(name)
            block = self._block()
            may_not_run = operand.before in _CONDITIONAL
            old = 0
            if known is not None:
                if is_kept:
                    old = known[0]
                    flags &= ~STARTS
                elif may_not_run:
                    # The old value is still there if this part is skipped.
                    old = known[0]
                elif block is not None and known[1] < block.start:
                    block.replaced.setdefault(
                        (self.scope, name), (*known, self.scope.is_checked(name)))
            if known is None and not flags:
                if name.partition("[")[0] not in _REQUEST_VARIABLES:
                    if not is_kept:
                        self.scope.checked.discard(name)
                    continue
            if not old:
                self.scope.checked.discard(name)
            position = known[1] if known is not None and (is_kept or may_not_run) else start
            self.scope.values[name] = (old | flags, position)

    def _block(self) -> _Frame | None:
        for frame in reversed(self.frames):
            if frame.bracket == "{":
                return frame
        return None

    # Checks

    def _report(self, rule_id: str, start: int, flags: int) -> None:
        self.found.append((start, rule_id, bool(flags & SURE)))

    def _check(self, danger: int, rule_id: str, start: int, flags: int) -> None:
        if danger & (PATH | URL) and flags & FIXED_HOST:
            return
        if flags & danger:
            self._report(rule_id, start, flags)

    def _show(self, start: int, flags: int) -> None:
        """Check a value that becomes part of the page."""
        if self.scope.is_plain:
            return
        if flags & HTML:
            self._report("php-xss", start, flags)
        elif flags & JSON and not self.in_script and not self.is_json:
            # Without a JSON header, the browser reads this as a web page. The
            # header may be sent somewhere else, so this is not certain.
            self._report("php-xss", start, 0)

    def _disabled(self, start: int) -> None:
        """A false or 0. Report it if it turns off a certificate check."""
        name = self.before_last.value.lower()
        if self.last.value not in ("=>", ",") or self.last.kind != SYMBOL:
            return
        if self.before_last.kind == NAME:
            if name in ("curlopt_ssl_verifypeer", "curlopt_ssl_verifyhost"):
                self._report("php-tls-check-disabled", self.before_last.start, SURE)
        elif self.before_last.kind == STRING and name == "session.cookie_httponly" or (
            # Guzzle and similar have an "HttpOnly" that only describes a cookie.
            self.before_last.value in ("httponly", "cookie_httponly")
            and self.last.value == "=>"
        ):
            self._report("php-insecure-cookie", self.before_last.start, 0)
        elif self.before_last.kind == STRING and self.last.value == "=>":
            if name in ("verify_peer", "verify_peer_name", "sslverify"):
                self._report("php-tls-check-disabled", self.before_last.start, SURE)
            elif name == "verify":  # Guzzle, but other code uses this word too
                self._report("php-tls-check-disabled", self.before_last.start, 0)
            elif name == "allowed_classes":
                for frame in reversed(self.frames[-3:]):
                    frame.is_safe = True

    def _enabled(self) -> None:
        """A true or 1. Report it if it shows errors to visitors."""
        if self.last.value == "," and self.before_last.kind == STRING and (
            self.before_last.value.lower() in _SHOWS_ERRORS
        ):
            self._report("php-debug-mode", self.before_last.start, 0)

    def _call(self, frame: _Frame, operand: _Operand, outer: _Frame) -> None:
        """Check a call, and work out what its result still contains."""
        name = frame.call
        arguments = frame.arguments
        first = arguments[0] if arguments else 0
        everything = 0
        for flags in arguments:
            everything |= flags
        if name in _CHECKING:
            self.scope.checked.update(frame.names)
        if name in _TYPE_CHECKS:
            self.scope.checks_type = True
        if operand.is_member:
            result = self._method(name, operand, first)
        else:
            result = self._function(name, frame, operand.start, first, everything)
        if result is None:
            result = self._result(name, frame, first, everything)
            if everything & (DANGERS | PASSWORD) and name in _PASSING:
                self._hand_over_names(frame, outer)
        operand.flags = result | everything & EITHER_RANDOM
        if name in _SIGNATURE_TEXTS:
            operand.flags |= everything & MAC
        operand.variable = ""
        operand.word = "request" if name == "request" else ""
        operand.is_member = False
        operand.names = frame.names if name == "list" else []

    def _method(self, name: str, operand: _Operand, first: int) -> int | None:
        if name in _REQUEST_METHODS and _REQUEST_OBJECT.search(operand.receiver):
            return INPUT | WHOLE if name == "all" else INPUT
        if name in _FILLING and first & WHOLE:
            # The model may list which fields can be filled.
            self._report("php-mass-assignment", operand.start, 0)
        if name == "withoutverifying":
            self._report("php-tls-check-disabled", operand.start, SURE)
        elif name == "createtemplate" or (
            name == "render" and operand.receiver.lower() == "blade"
        ):
            self._check(CODE, "php-template-injection", operand.start, first)
        elif name == "xpath" or (
            name in ("query", "evaluate")
            and (first & XPATH or "xpath" in operand.receiver.lower())
        ):
            self._check(QUERY, "php-xpath-injection", operand.start, first)
        elif name in _RAW_SQL_METHODS:
            self._check(SQL, "php-sql-injection", operand.start, first)
        elif name in _SQL_METHODS and (
            first & SQL_TEXT or _DATABASE.search(operand.receiver)
        ):
            self._check(SQL, "php-sql-injection", operand.start, first)
        return None if name in _ESCAPING else 0

    def _function(
        self, name: str, frame: _Frame, start: int, first: int, everything: int
    ) -> int | None:
        """Report dangerous calls. Returns the result if it is a special one."""
        arguments = frame.arguments
        if name in _SQL_FUNCTIONS:
            index = _SQL_FUNCTIONS[name]
            if index is None:
                flags = everything
            else:
                flags = arguments[index] if len(arguments) > index else 0
            self._check(SQL, "php-sql-injection", start, flags)
        elif name in _SHELL_FUNCTIONS:
            self._check(SHELL, "php-command-injection", start, first)
        elif name in _CODE_FUNCTIONS:
            flags = everything if name == "create_function" else first
            self._check(CODE, "php-code-injection", start, flags)
            if name == "eval" and not flags & CODE and frame.literals[:1] == [None]:
                self._report("php-eval", start, 0)
        elif name == "unserialize":
            if not frame.is_safe:
                self._check(CODE, "php-unsafe-unserialize", start, first)
        elif name in _FILE_FUNCTIONS:
            if name in ("copy", "rename", "move_uploaded_file"):
                for flags in arguments[:2]:
                    self._check(PATH, "php-path-traversal", start, flags)
                if name == "move_uploaded_file" and len(arguments) > 1 and (
                    arguments[1] & UPLOAD_NAME and not arguments[1] & PATH
                ):
                    self._report("php-unsafe-upload", start,
                                 0 if self.scope.checks_type else arguments[1])
            elif not first & WEB:
                self._check(PATH, "php-path-traversal", start, first)
            if name in _FETCHING and first & (LEADING | WEB):
                self._check(URL, "php-ssrf", start, first)
            if first & INPUT_STREAM:
                return INPUT
        elif name in _LDAP_FUNCTIONS:
            if len(arguments) > 2:
                self._check(QUERY, "php-ldap-injection", start, arguments[2])
        elif name == "extract":
            self._check(CODE, "php-variable-overwrite", start, first)
        elif name in ("parse_str", "mb_parse_str"):
            if len(arguments) == 1:
                self._check(CODE, "php-variable-overwrite", start, first)
        elif name == "mail":
            if len(arguments) > 3 and arguments[3] & SURE:
                self._check(CODE, "php-mail-injection", start, arguments[3])
        elif name in ("openssl_encrypt", "openssl_decrypt"):
            if len(frame.literals) > 1 and _WEAK_CIPHER.search(frame.literals[1] or ""):
                self._report("php-weak-encryption", start, SURE)
        elif name == "mcrypt_encrypt":
            self._report("php-weak-encryption", start, SURE)
        elif name in _REQUEST_SENDING:
            self._check(URL, "php-ssrf", start, first)
        elif name == "curl_setopt":
            if frame.is_curl_address and len(arguments) > 2:
                self._check(URL, "php-ssrf", start, arguments[2])
        elif name == "header":
            if frame.literals[:1] and _JSON_HEADER.match(frame.literals[0] or ""):
                self.is_json = True
            if frame.literals[:1] and _PLAIN_HEADER.match(frame.literals[0] or ""):
                self.scope.is_plain = True
            if first & ORIGIN_HEADER and first & URL and first & SURE:
                self._report("php-cors-any-site", start, SURE)
            if first & LOCATION and not first & FIXED:
                self._check(URL, "php-open-redirect", start, first)
        elif name in _REDIRECTING:
            if not first & FIXED:
                self._check(URL, "php-open-redirect", start, first)
        elif name in _PRINTING:
            if name != "print_r" or len(arguments) == 1:
                flags = self._formatted(frame) if name == "printf" else everything
                self._show(start, flags)
        elif name in _FAST_HASHES:
            index = 1 if name == "hash" else 0
            # With an iv, this makes a key to decrypt a file and stores nothing.
            if len(arguments) > index and arguments[index] & PASSWORD and (
                self.last_iv < frame.start
            ):
                self._report("php-weak-password-hash", start, SURE)
        elif name == "hash_hmac":
            return MAC
        elif name in _WEAK_RANDOM:
            return RANDOM
        elif name in _STRONG_RANDOM:
            return STRONG_RANDOM
        elif name in _REQUEST_FUNCTIONS:
            if name == "filter_input":
                return _filtered(INPUT, frame.filter)
            if name != "request" or arguments != [0] or frame.literals != [None]:
                return INPUT
        return None

    def _result(self, name: str, frame: _Frame, first: int, everything: int) -> int:
        """Work out which dangers are left in the result of a function."""
        if name in ("sprintf", "vsprintf"):
            everything = self._formatted(frame)
        if name in _DECODING and everything & _DECODING[name]:
            everything = (everything | DANGERS) & ~_DECODING[name]
        if name == "pg_escape_identifier":
            return everything & ~SQL | (IDENTIFIER if everything & SQL else 0)
        if name in _ESCAPING:
            flags = everything & ~_ESCAPING[name]
            if everything & DANGERS and not (_ENCODING.get(name) == JSON and frame.is_safe):
                flags |= _ENCODING.get(name, 0)
            return flags if flags & DANGERS else flags & ~SURE
        if name == "array_map" and len(arguments := frame.arguments) > 1 and frame.literals[0]:
            values = 0
            for flags in arguments[1:]:
                values |= flags
            callback = frame.literals[0].lower().lstrip("\\")
            return 0 if callback == name else self._result(callback, frame, values, values)
        if name == "filter_var":
            return _filtered(first, frame.filter)
        if name in _CLEANING:
            return everything & ~(SURE | STARTS)
        if name in _PASSING:
            start = first if name in _KEEPS_START else 0
            return everything & ~STARTS | start & STARTS
        return 0

    def _formatted(self, frame: _Frame) -> int:
        """The arguments of sprintf. Formats such as %d only let numbers through."""
        first = frame.arguments[0]
        if frame.literals[0] is not None and not _TEXT_FORMAT.search(frame.literals[0]):
            return first
        flags = first
        for other in frame.arguments[1:]:
            flags |= other & ~STARTS
        if flags & SQL_ESCAPED and frame.literals[0] is not None:
            flags = _formatted_sql(frame.literals[0], flags)
        if flags & JSON and _SCRIPT_TAG.search(frame.literals[0] or ""):
            flags &= ~JSON
        return flags


def _next_quote(current: str, quote: str) -> str:
    """The quote that is open after this one."""
    if not current:
        return quote
    return "" if current == quote else current


def _formatted_sql(text: str, flags: int) -> int:
    """Check that each %s for an escaped value has quotes around it."""
    quote, position = "", 0
    for found in _TEXT_FORMAT.finditer(text):
        for mark in _QUOTE.findall(text, position, found.start()):
            quote = _next_quote(quote, mark)
        position = found.end()
        if not quote:
            flags |= SQL
    return flags & ~SQL_ESCAPED


def _is_weak_secret(name: str, flags: int) -> bool:
    return flags & EITHER_RANDOM == RANDOM and bool(_SECRET_NAME.search(name))


def _settle(flags: int) -> int:
    """Finish one of two possible values, so that its start says nothing more."""
    if flags & FIXED_HOST:
        flags &= ~(PATH | URL)
    if flags & FIXED_PATH:
        flags &= ~URL
    return flags & ~FIXED


def _filtered(flags: int, name: str) -> int:
    """What is left after filter_var or filter_input with this filter."""
    if name in ("", "filter_default", "filter_unsafe_raw"):
        return flags
    if name in ("filter_validate_url", "filter_validate_email", "filter_callback",
                "filter_validate_domain", "filter_validate_regexp"):
        return flags & ~SURE
    if name == "filter_validate_ip":  # it can still be an internal address
        return flags & URL
    if name.startswith("filter_sanitize_") and "number" not in name:
        return flags & ~(HTML | SURE)
    return 0
