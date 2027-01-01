"""Checks for Python."""

import re
from collections.abc import Sequence

from leaktrail.detectors.code.engine import (
    CODE, HTML, INPUT, NUMBERS, PASSWORD, PATH, QUERY, RANDOM, RECEIVER, REDIRECT, REGEX,
    SHELL, SHELLS, SQL, STRONG_RANDOM, SURE, URL, Call, Reader, Risk, Scope, Setting, Sink, Spec,
    Value, allows_origin, by_word, find_symbol, is_query, split, words,
)
from leaktrail.detectors.code.language import Language
from leaktrail.detectors.code.lexer import GROUP, NAME, STRING, Syntax, Token

_ON_THIS_SITE = INPUT & ~(URL | REDIRECT)  # always starts with a slash or this host


def _runs_shell(call: Call) -> bool:
    shell = call.named.get("shell")
    if shell is not None and shell.text == "True":
        return True
    command = call.argument(0, "args")
    return command is not None and bool(SHELLS.intersection(command.texts[:1]))


def _is_page(call: Call) -> bool:
    content_type = call.named.get("content_type") or call.named.get("mimetype") or (
        call.named.get("media_type"))
    return content_type is None or "html" in (content_type.literal or "html")


def _loads_objects(call: Call) -> bool:
    loader = call.argument(1, "Loader")
    return loader is None or "safe" not in loader.text.lower()


def _is_ldap(call: Call) -> bool:
    return "search_filter" in call.named or "ldap" in call.value.text.lower()


def _is_reflected(call: Call) -> bool:
    return bool(call.arguments[0].flags & SURE)


_SINKS = by_word([
    *(Sink(f"*.{name}", SQL, "sql-injection", 0, argument, when=is_query)
      for name, argument in (
          ("execute", "sql"), ("executemany", "sql"), ("executescript", "sql_script"),
          ("fetch", "query"), ("fetchrow", "query"), ("fetchval", "query"),
          ("read_sql", "sql"), ("read_sql_query", "sql"))),
    Sink("*.objects.raw", SQL, "sql-injection"),
    Sink("=eval", CODE, "code-injection"),
    Sink("=exec", CODE, "code-injection"),
    Sink("os.system", SHELL, "command-injection"),
    Sink("os.popen", SHELL, "command-injection"),
    Sink("subprocess.getoutput", SHELL, "command-injection"),
    Sink("subprocess.getstatusoutput", SHELL, "command-injection"),
    Sink("asyncio.create_subprocess_shell", SHELL, "command-injection"),
    *(Sink(f"subprocess.{name}", SHELL, "command-injection", 0, "args", _runs_shell)
      for name in words("run call check_call check_output Popen")),
    Sink("render_template_string", CODE, "template-injection", 0, "source"),
    Sink("jinja2.Template", CODE, "template-injection"),
    *(Sink(f"{name}", CODE, "unsafe-deserialization")
      for name in words("pickle.loads pickle.load cPickle.loads dill.loads marshal.loads "
                        "jsonpickle.decode yaml.unsafe_load shelve.open")),
    Sink("yaml.load", CODE, "unsafe-deserialization", when=_loads_objects),
    Sink("=open", PATH, "path-traversal", 0, "file"),
    Sink("io.open", PATH, "path-traversal", 0, "file"),
    *(Sink(f"os.{name}", PATH, "path-traversal")
      for name in words("remove unlink rmdir removedirs mkdir makedirs listdir scandir "
                        "rename replace walk")),
    *(Sink(f"shutil.{name}", PATH, "path-traversal")
      for name in words("rmtree copy copy2 copyfile copytree move")),
    *(Sink(f"shutil.{name}", PATH, "path-traversal", 1)
      for name in words("copy copy2 copyfile copytree move")),
    Sink("flask.send_file", PATH, "path-traversal"),
    Sink("FileResponse", PATH, "path-traversal", 0, "path"),
    *(Sink(f"Path().{name}", PATH, "path-traversal", RECEIVER)
      for name in words("open read_text read_bytes write_text write_bytes unlink mkdir "
                        "iterdir")),
    Sink("*.save", PATH, "path-traversal", when=lambda call: bool(call.value.receiver & PATH)),
    *(Sink(f"{client}.{name}", URL, "ssrf", 0, "url")
      for client in ("requests", "httpx", "requests.Session()", "httpx.Client()",
                     "httpx.AsyncClient()", "aiohttp.ClientSession()")
      for name in words("get post put patch delete head options stream")),
    Sink("requests.request", URL, "ssrf", 1, "url"),
    Sink("httpx.request", URL, "ssrf", 1, "url"),
    Sink("urllib.request.urlopen", URL, "ssrf", 0, "url"),
    Sink("urllib.request.Request", URL, "ssrf", 0, "url"),
    Sink("urllib2.urlopen", URL, "ssrf"),
    Sink("urllib.request.urlretrieve", URL, "ssrf"),
    Sink("HttpResponse", HTML, "xss", 0, "content", _is_page),
    Sink("HTMLResponse", HTML, "xss", 0, "content", _is_page),
    Sink("Markup", HTML, "xss"),
    Sink("mark_safe", HTML, "xss"),
    Sink("redirect", REDIRECT, "open-redirect", 0, "location"),
    Sink("HttpResponseRedirect", REDIRECT, "open-redirect"),
    Sink("HttpResponsePermanentRedirect", REDIRECT, "open-redirect"),
    Sink("RedirectResponse", REDIRECT, "open-redirect", 0, "url"),
    *(Sink(f"hashlib.{name}", PASSWORD, "weak-password-hash")
      for name in words("md5 sha1 sha224 sha256 sha384 sha512")),
    *(Sink(f"hashlib.{name}().update", PASSWORD, "weak-password-hash")
      for name in words("md5 sha1 sha256 sha512 new")),
    Sink("hashlib.new", PASSWORD, "weak-password-hash", 1, "data"),
    *(Sink(f"re.{name}", REGEX, "regex-injection", 0, "pattern")
      for name in words("compile search match fullmatch findall finditer split sub subn")),
    *(Sink(f"*.{name}", QUERY, "ldap-injection", 2, "filterstr")
      for name in words("search_s search_st search_ext search_ext_s")),
    Sink("*.search", QUERY, "ldap-injection", 1, "search_filter", _is_ldap),
    Sink("*.xpath", QUERY, "xpath-injection"),
    Sink("etree.XPath", QUERY, "xpath-injection"),
    *(Sink(f"*.headers.{name}", URL, "cors-any-site", 1, when=allows_origin)
      for name in words("set add setdefault")),
    Sink("*.set_header", URL, "cors-any-site", 1, when=allows_origin),
])

_RISKS = by_word([
    *(Risk(f"{cipher}.new", "weak-encryption") for cipher in words("DES DES3 ARC2 ARC4")),
    *(Risk(f"algorithms.{cipher}", "weak-encryption")
      for cipher in words("TripleDES ARC4 Blowfish")),
    Risk("modes.ECB", "weak-encryption"),
    # Python 3.14 refuses files outside the folder by default.
    Risk("tarfile.open().extractall", "unsafe-archive",
         lambda call: False if "filter" in call.named else None),
])

_SPEC = Spec(
    prefix="py",
    names={"request": "@request"},
    types={
        "Request": "@request", "HttpRequest": "@request", "WSGIRequest": "@request",
    },
    aliases={
        "flask.request": "@request", "bottle.request": "@request",
        "self.request": "@request", "Path().parent": "Path()", "Path().resolve()": "Path()",
        "Path().joinpath()": "Path()", "pathlib.Path()": "Path()",
        "pathlib.Path": "Path",
    },
    sources={
        **dict.fromkeys(
            [f"@request.{name}" for name in words(
                "args form values cookies headers data json files stream view_args GET POST "
                "COOKIES META FILES body query_params path_params query match_info "
                "query_string get_json() get_data() json() form() body() get_argument()"
            )] + ["self.get_argument()", "self.get_query_argument()",
                  "self.get_body_argument()"], INPUT),
        **dict.fromkeys(
            ("@request.url", "@request.path", "@request.full_path",
             "@request.get_full_path()", "@request.base_url"), _ON_THIS_SITE & ~PATH),
    },
    sinks=_SINKS,
    assigned=by_word([
        Sink("*.Access-Control-Allow-Origin", URL, "cors-any-site", when=_is_reflected),
    ]),
    risks=_RISKS,
    risky_names={
        "_create_unverified_context": "tls-check-disabled",
        "MODE_ECB": "weak-encryption",
        "AutoAddPolicy": "ssh-host-unchecked", "WarningPolicy": "ssh-host-unchecked",
        **dict.fromkeys(
            words("PROTOCOL_SSLv2 PROTOCOL_SSLv3 PROTOCOL_TLSv1 PROTOCOL_TLSv1_1"), "old-tls"),
    },
    suspect_names={"csrf_exempt": "csrf-disabled"},
    settings={
        "verify": Setting("tls-check-disabled", ("false",)),
        # Often the name of a setting that somebody chooses, and not the choice.
        "verify_ssl": Setting("tls-check-disabled", ("false",), is_sure=False),
        "verify_mode": Setting("tls-check-disabled", ("ssl.cert_none", "cert_none")),
        "cert_reqs": Setting("tls-check-disabled", ("ssl.cert_none", "cert_none")),
        "debug": Setting("debug-mode", ("true",), path="app.run"),
        "DEBUG": Setting("debug-mode", ("true",), is_sure=False),  # only in settings of Django
        "verify_signature": Setting("jwt-not-verified", ("false",)),
        "resolve_entities": Setting("xxe", ("true",), path="XMLParser"),
        "minimum_version": Setting("old-tls", (
            "ssl.tlsversion.sslv3", "ssl.tlsversion.tlsv1", "ssl.tlsversion.tlsv1_1",
            "tlsversion.sslv3", "tlsversion.tlsv1", "tlsversion.tlsv1_1")),
        "httponly": Setting("insecure-cookie", ("false",), False, "set_cookie"),
        "secure": Setting("insecure-cookie", ("false",), False, "set_cookie"),
        "SESSION_COOKIE_HTTPONLY": Setting("insecure-cookie", ("false",), False),
    },
    passing=words(
        "str repr bytes bytearray format join strip lstrip rstrip lower upper title "
        "capitalize encode decode get getlist getvalue items values keys pop copy split "
        "rsplit splitlines partition rpartition list tuple dict set sorted reversed next "
        "iter zip enumerate map filter loads unquote unquote_plus b64decode "
        "urlsafe_b64decode text literal Path PurePath joinpath with_name with_suffix "
        "expanduser abspath urljoin removeprefix removesuffix zfill ljust "
        "force_str smart_str format_map first to_dict dict model_dump read parse_qs "
        "getfirst cast"
    ),
    keeps_start=words("str format strip rstrip lstrip encode decode text join urljoin"),
    cleaning=words(
        "replace sub translate resolve realpath normpath urlparse urlsplit safe_join "
        "clean sanitize"),
    escaping={
        "escape": HTML | REGEX, "dumps": HTML, "conditional_escape": HTML, "escapejs": HTML,
        "quote": HTML | URL | PATH | SQL | SHELL | REDIRECT,
        "quote_plus": HTML | URL | PATH | SQL | REDIRECT,
        "urlencode": HTML | URL | PATH | SQL | REDIRECT,
        "basename": PATH, "secure_filename": PATH, "get_valid_filename": PATH,
        "escape_filter_chars": QUERY, "escape_rdn": QUERY,
        "quote_ident": SQL, "Identifier": SQL, "Literal": SQL,
    },
    checking=words(
        "match fullmatch search startswith endswith isdigit isalnum isalpha isdecimal "
        "isidentifier url_has_allowed_host_and_scheme is_safe_url index find "
        "is_relative_to"
    ),
    adding=words("append extend add insert write"),
    random={
        "random.": RANDOM, "random.SystemRandom": STRONG_RANDOM, "secrets.": STRONG_RANDOM,
        "os.urandom": STRONG_RANDOM, "uuid.uuid4": STRONG_RANDOM,
    },
    signing=("hmac.new()", "hmac.digest()"),
)
_OPERATORS = frozenset("and or not in is if else".split())
_HEADERS = frozenset("if elif while for with try else finally except class match case".split())
_ROUTES = frozenset(
    "route get post put delete patch websocket api_route head options".split())
_ROUTE_VALUE = re.compile(r"<(?:(\w{1,99})(?:\([^)>]{0,99}\))?:)?(\w{1,99})>|\{(\w{1,99})(:path)?\}")
# FastAPI turns the value into one of these, so it is no longer free text.
_CHECKED_TYPES = NUMBERS | words("Depends Session AsyncSession BackgroundTasks Response")


# Settings for the computer of a developer are expected to turn debugging on.
_DJANGO_SETTINGS = re.compile(
    r"(?i)(?:^|/)settings(?:/(?!dev|local|test)[^/]+)?\.py$|(?:^|/)settings_?prod[^/]*\.py$")


class _Route:
    """What a decorator such as @app.route("/user/<name>") says."""

    def __init__(self, word: str, address: str) -> None:
        self.is_flask = word == "route" or "<" in address
        self.values: dict[str, bool] = {}  # name: whether it can contain a slash
        for found in _ROUTE_VALUE.finditer(address[:2000]):
            kind, name, other, is_path = found.groups()
            if kind not in ("int", "float", "uuid"):
                self.values[name or other] = kind == "path" or bool(is_path)


class _PythonReader(Reader):
    spec = _SPEC
    syntax = Syntax(
        comment="#", triple_quotes=True, has_indentation=True, prefixes="rRbBuUfFtT"
    )
    keyword_symbol = "="
    has_new = False

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self.route: _Route | None = None  # of the next function
        self.uses_flask = False
        self.is_settings = bool(_DJANGO_SETTINGS.search(path))
        self.outside: set[str] = set()  # names that "global" makes shared

    def statement(self, tokens: Sequence[Token], index: int) -> int:
        token = tokens[index]
        if token.is_group("{") and token.parts and token.parts[0].is_first:
            self.nested(token)
            return index + 1
        if token.is_symbol(";", ":"):
            return index + 1
        if token.is_name("async"):
            return index + 1
        end = index + 1
        while end < len(tokens) and not tokens[end].is_first and (
            not tokens[end].is_symbol(";")
        ):
            end += 1
        line = tokens[index:end]
        word = token.value if token.kind == NAME else ""
        if token.is_symbol("@"):
            self._decorator(line[1:])
            return end

        if word == "def":
            self._function(line)
            return end
        if word in ("import", "from") and len(line) > 1:
            self._import(line)
            return end
        colon = find_symbol(line, ":")
        if word in _HEADERS and colon > 0 and (
            word not in ("match", "case") or line[-1].is_group("{")
        ):
            if word == "class":
                body = line[colon + 1 :]
                if body and body[0].is_group("{"):
                    self.body(body[0].parts, body[0].start, Scope(self.scope))
                return end
            self._header(word, line[1:colon])
            after = index + colon + 1
            while after < len(tokens) and not (
                tokens[after].is_first or tokens[after].is_group("{")
            ):
                after = self.optional(tokens, after)  # if a: b = 1; c = 2
            return after
        if word == "return":
            for part in list(split(line[1:], ","))[:1]:
                self.returned(self.expression(part), token.start)
            return end
        if word == "global":
            self.outside.update(token.value for token in line[1:] if token.kind == NAME)
            return end
        if word in ("nonlocal", "pass", "raise", "assert", "del"):
            self.expression(line[1:])
            return end
        self._assign_line(line)
        return end

    def bind(
        self, name: str, flags: int, path: str, start: int, is_kept: bool = False
    ) -> None:
        super().bind(name, flags, path, start, is_kept)
        if name in self.outside and name in self.scope.values:
            scope = self.scope
            while scope.parent is not None:
                scope = scope.parent
            scope.values[name] = self.scope.values[name]

    def _assign_line(self, line: Sequence[Token]) -> None:
        """Read a = b = c, a, b = c, d and expressions without a name."""
        parts = list(split(line, "="))
        if len(parts) < 2 or not any(token.is_symbol("=") for token in line):
            for part in split(line, ","):
                self.assignment(part)
            return
        if len(parts) > 50:
            parts = parts[-50:]
        values = [self.expression(part) for part in split(parts[-1], ",")]
        for target in parts[:-1]:
            if len(target) == 1 and target[0].is_group("(", "["):
                target = target[0].parts
            names = list(split(target, ","))
            for position, name in enumerate(names):
                if len(names) == len(values):
                    value = values[position]
                elif len(names) == 1:  # a tuple
                    value = Value()
                    for item in values:
                        value.flags |= item.flags
                else:
                    value = Value(values[0].flags if values else 0)
                self.assign(name, value, "=")

    def _header(self, word: str, tokens: Sequence[Token]) -> None:
        if word == "for":
            self._loop(tokens)
            return
        for part in split(tokens, ","):
            at = next((i for i, token in enumerate(part) if token.is_name("as")), -1)
            if at > 0:
                self.assign(part[at + 1 :], self.expression(part[:at]), "=")
            else:
                self.assignment(part)

    def _loop(self, tokens: Sequence[Token]) -> None:
        """Read name in values."""
        at = next((i for i, token in enumerate(tokens) if token.is_name("in")), -1)
        if at < 0:
            return
        value = self.expression(tokens[at + 1 :])
        item = Value(value.flags)
        for name in split(tokens[:at], ","):
            if len(name) == 1 and name[0].is_group("(", "["):
                for inner in split(name[0].parts, ","):
                    self.assign(inner, item, "=")
            else:
                self.assign(name, item, "=")

    def _import(self, line: Sequence[Token]) -> None:
        module = ""
        rest = line[1:]
        if line[0].value == "from":
            at = next((i for i, token in enumerate(line) if token.is_name("import")), 0)
            module = "".join(token.value for token in line[1:at])
            rest = line[at + 1 :]
            if len(rest) == 1 and rest[0].kind == GROUP:
                rest = rest[0].parts
        for part in split(rest, ","):
            part_names = [token.value for token in part if token.kind == NAME]
            if not part_names:
                continue
            if module:
                name, path = part_names[-1], f"{module}.{part_names[0]}"
            elif "as" in part_names:
                name, path = part_names[-1], ".".join(part_names[:-2])
            else:
                name = path = part_names[0]
            self.uses_flask |= path.startswith("flask")
            path = _SPEC.aliases.get(path, path)
            self.scope.values[name] = (0, path, part[0].start)

    def _decorator(self, tokens: Sequence[Token]) -> None:
        self.expression(tokens)
        if len(tokens) > 2 and tokens[-1].is_group("(") and tokens[-2].value in _ROUTES:
            first = next(iter(tokens[-1].parts), None)
            if first and first.kind == STRING and first.value[:1] in ("/", ""):
                self.route = _Route(tokens[-2].value, first.value)

    def _function(self, line: Sequence[Token]) -> None:
        route, self.route = self.route, None
        name = line[1].value if len(line) > 1 else ""
        at = next((i for i, token in enumerate(line) if token.is_group("(")), -1)
        if at < 0:
            return
        outside, self.outside = self.outside, set()
        scope = Scope(self.scope, name)
        scope.returns_html = route is not None and self.uses_flask
        for part in split(line[at].parts, ","):
            self._parameter(part, scope, route)
        colon = at + 1 + find_symbol(line[at + 1 :], ":")
        body = line[colon + 1 :] if colon > at else ()
        if len(body) == 1 and body[0].is_group("{"):
            body = body[0].parts
        self.body(body, line[0].start, scope)
        self.outside = outside

    def _parameter(self, part: Sequence[Token], scope: Scope, route: _Route | None) -> None:
        part = [token for token in part if not token.is_symbol("*", "**")]
        if not part or part[0].kind != NAME:
            return
        name = part[0].value
        equals = find_symbol(part, "=")
        types = {
            inner.value for token in part[1:] for inner in (token, *token.parts)
            if inner.kind == NAME
        }
        flags, path = 0, ""
        for type_name in types:
            path = path or self.spec.types.get(type_name, "")
        if route and not path and not types & _CHECKED_TYPES:
            if name in route.values:
                flags = INPUT if route.values[name] else INPUT & ~PATH
            elif not route.is_flask and name != "self" and (
                equals < 0 or len(types) > 0 or part[-1].kind in (STRING, NAME)
            ):
                flags = INPUT
        if not path and name == "request" and not types:
            path = "@request"
        scope.values[name] = (flags, path, part[0].start)

    # Expressions

    def is_operator(self, token: Token) -> bool:
        return token.kind == NAME and token.value in _OPERATORS

    def keeps_division(self) -> bool:
        return True  # Path(a) / b

    def is_arrow(self, tokens: Sequence[Token], index: int) -> bool:
        return False

    def parts(self, group: Token, *symbols: str) -> list[list[Token]]:
        if any(token.is_name("for") for token in group.parts):
            return [list(group.parts)]  # [a for a, b in c]
        return super().parts(group, *symbols)

    def expression(self, tokens: Sequence[Token]) -> Value:
        starts = [i for i, token in enumerate(tokens) if token.is_name("for") and i]
        if not starts:
            return super().expression(tokens)
        for start, end in zip(starts, [*starts[1:], len(tokens)]):
            loop = tokens[start + 1 : end]
            condition = next((i for i, token in enumerate(loop) if token.is_name("if")), -1)
            if condition >= 0:
                self._loop(loop[:condition])
                super().expression(loop[condition + 1 :])
            else:
                self._loop(loop)
        head = tokens[: starts[0]]
        if head and head[-1].is_name("async"):
            head = head[:-1]
        return super().expression(head)

    def primary(self, tokens: Sequence[Token], index: int) -> tuple[Value, int]:
        if tokens[index].is_name("lambda"):
            colon = find_symbol(tokens[index:], ":")
            if colon < 0:
                return Value(), len(tokens)
            outer, self.scope = self.scope, Scope(self.scope)
            for token in tokens[index + 1 : index + colon]:
                if token.kind == NAME:
                    self.scope.values[token.value] = (0, "", token.start)
            self.expression(tokens[index + colon + 1 :])
            self.scope = outer
            return Value(), len(tokens)
        return super().primary(tokens, index)

    def option(self, word: str, path: str, value: Value, start: int) -> None:
        if word == "verify" and "jwt" in path:  # not the certificate
            if value.text == "False":
                self.report("jwt-not-verified", start, SURE)
            return
        if word == "DEBUG" and not self.is_settings:
            return
        super().option(word, path, value, start)

    def special(self, call: Call, start: int) -> Value | None:
        first = call.arguments[0] if call.arguments else None
        if call.value.path in ("eval", "exec") and first and first.literal is None and (
            not first.flags & CODE
        ):
            self.report("eval", start, 0)
        return None


def _check(text: str, path: str) -> list[tuple[int, str, bool]]:
    return _PythonReader(path).find(text)


PYTHON = Language(
    name="Python", suffixes=(".py", ".pyw"), rules_file="python.toml", check=_check
)
