"""Checks for Go."""

import re
from collections.abc import Sequence

from leaktrail.detectors.code.engine import (
    ANY, CODE, HTML, HTML_TEXT, INPUT, PASSWORD, PATH, QUERY, RANDOM, REDIRECT, SHELL, SQL,
    STRONG_RANDOM, URL, Call, Reader, Risk, Scope, Setting, Sink, Spec, Value, allows_origin,
    by_word, find_symbol, is_query, may_be, split, words,
)
from leaktrail.detectors.code.language import Language
from leaktrail.detectors.code.lexer import NAME, STRING, SYMBOL, Syntax, Token

_ON_THIS_SITE = INPUT & ~(URL | REDIRECT)  # always starts with a slash


def _has_context(call: Call) -> bool:
    """pgx takes a context first, but in database/sql the second one is a value."""
    if not call.arguments:
        return False
    first = call.arguments[0]
    is_context = "ctx" in first.text.lower() or "context" in (first.text + first.path).lower()
    return is_context and is_query(call)


def _writes_page(call: Call) -> bool | None:
    """Go works out from the start of the response whether it is HTML."""
    if not call.arguments or call.arguments[0].path != "@response":
        return False
    if any(argument.flags & HTML_TEXT for argument in call.arguments[1:]):
        return True
    first = call.arguments[1] if len(call.arguments) > 1 else None
    is_start = first is not None and (first.literal is None or first.literal.startswith("%"))
    return None if is_start else False


def _has_tag(call: Call) -> bool | None:
    return True if call.arguments[0].flags & HTML_TEXT else None


_SINKS = by_word([
    *(Sink(f"*.{name}", SQL, "sql-injection", when=is_query)
      for name in words("Query QueryRow Exec Prepare Queryx QueryRowx MustExec NamedExec "
                        "NamedQuery Raw Where Order Having")),
    *(Sink(f"*.{name}", SQL, "sql-injection", 1, when=is_query)
      for name in words("QueryContext QueryRowContext ExecContext PrepareContext Get Select "
                        "QueryxContext NamedExecContext")),
    *(Sink(f"*.{name}", SQL, "sql-injection", 1, when=_has_context)
      for name in words("Query QueryRow Exec")),
    Sink("exec.Command", SHELL, "command-injection"),
    Sink("exec.CommandContext", SHELL, "command-injection", 1),
    Sink("exec.Command", SHELL, "command-injection", ANY, when=Call.uses_shell),
    Sink("exec.CommandContext", SHELL, "command-injection", ANY, when=Call.uses_shell),
    *(Sink(f"os.{name}", PATH, "path-traversal")
      for name in words("Open OpenFile Create ReadFile WriteFile Remove RemoveAll Mkdir "
                        "MkdirAll ReadDir Rename")),
    Sink("os.Rename", PATH, "path-traversal", 1),
    *(Sink(f"ioutil.{name}", PATH, "path-traversal")
      for name in words("ReadFile WriteFile ReadDir")),
    Sink("http.ServeFile", PATH, "path-traversal", 2),
    *(Sink(f"@gin.{name}", PATH, "path-traversal") for name in words("File SendFile")),
    Sink("@gin.SaveUploadedFile", PATH, "path-traversal", 1),
    *(Sink(f"{client}.{name}", URL, "ssrf")
      for client in ("http", "http.DefaultClient", "http.Client")
      for name in words("Get Head Post PostForm")),
    Sink("http.NewRequest", URL, "ssrf", 1),
    Sink("http.NewRequestWithContext", URL, "ssrf", 2),
    *(Sink(f"fmt.{name}", HTML, "xss", ANY, when=_writes_page)
      for name in words("Fprintf Fprint Fprintln")),
    Sink("io.WriteString", HTML, "xss", 1, when=_writes_page),
    Sink("@response.Write", HTML, "xss", when=_has_tag),
    Sink("template.HTML", HTML, "xss"),
    Sink("template.JS", HTML, "xss"),
    Sink("@gin.HTMLBlob", HTML, "xss", 1),
    Sink("http.Redirect", REDIRECT, "open-redirect", 2),
    Sink("@gin.Redirect", REDIRECT, "open-redirect", 1),
    *(Sink(name, PASSWORD, "weak-password-hash")
      for name in words("md5.Sum sha1.Sum sha256.Sum256 sha256.Sum224 sha512.Sum512 "
                        "md5.New().Write sha1.New().Write sha256.New().Write "
                        "sha512.New().Write")),
    Sink("io.WriteString", PASSWORD, "weak-password-hash", 1, when=lambda call: (
        re.match(r"(?:md5|sha\d{1,3})\.New", call.arguments[0].path) is not None)),
    Sink("ldap.NewSearchRequest", QUERY, "ldap-injection", ANY),
    Sink("template.New().Parse", CODE, "template-injection"),
    Sink("=text/template.New().Parse", CODE, "template-injection"),
    Sink("*.Header().Set", URL, "cors-any-site", 1, when=allows_origin),
    Sink("*.Header().Add", URL, "cors-any-site", 1, when=allows_origin),
    Sink("@gin.Header", URL, "cors-any-site", 1, when=allows_origin),
])

_RISKS = by_word([
    *(Risk(path, "weak-encryption")
      for path in ("des.NewCipher", "des.NewTripleDESCipher", "rc4.NewCipher")),
    # Reading a token without checking it is fine, as long as it is checked later.
    Risk("*.ParseUnverified", "jwt-not-verified", may_be),
])

_SPEC = Spec(
    prefix="go",
    types={
        "http.Request": "@request", "http.ResponseWriter": "@response",
        "gin.Context": "@gin", "echo.Context": "@gin", "fiber.Ctx": "@gin",
    },
    aliases={
        "@gin.Request": "@request", "@gin.Request()": "@request", "@gin.Writer": "@response",
        "@gin.Response()": "@response",
    },
    sources={
        **dict.fromkeys(
            [f"@request.{name}" for name in words(
                "Form PostForm Header Body Host MultipartForm FormValue() PostFormValue() "
                "URL.Query() URL.RawQuery PathValue() Cookie() Cookies() FormFile() "
                "UserAgent() Referer()")]
            + [f"@gin.{name}()" for name in words(
                "Query DefaultQuery QueryArray QueryParam QueryParams PostForm "
                "DefaultPostForm FormValue Param Params GetHeader GetRawData Cookie "
                "FormFile Body BodyRaw Get")]
            + ["mux.Vars()", "chi.URLParam()"], INPUT),
        **dict.fromkeys(("@request.URL.Path", "@request.RequestURI", "@request.URL.String()",
                         "@request.URL"), _ON_THIS_SITE & ~PATH),
    },
    sinks=_SINKS,
    risks=_RISKS,
    risky_names={
        "InsecureIgnoreHostKey": "ssh-host-unchecked",
        "UnsafeAllowNoneSignatureType": "jwt-not-verified",
    },
    settings={
        "InsecureSkipVerify": Setting("tls-check-disabled", ("true",)),
        "MinVersion": Setting(
            "old-tls", ("tls.versionssl30", "tls.versiontls10", "tls.versiontls11")),
        "HttpOnly": Setting("insecure-cookie", ("false",), is_sure=False),
    },
    passing=words(
        "Sprintf Sprint Sprintln Join Split SplitN Fields TrimSpace Trim TrimPrefix "
        "TrimSuffix TrimLeft TrimRight ToLower ToUpper string byte Get Value String Bytes "
        "ReadAll Parse append Title Repeat QueryUnescape PathUnescape DecodeString "
        "EncodeToString Text FromSlash ToSlash Abs NewReader NewBufferString NewBuffer Itoa "
        "Values Intn Int63 Int31n"
    ),
    keeps_start=words("Sprintf string TrimSpace String Join byte Sprint"),
    cleaning=words("Replace ReplaceAll Clean ReplaceAllString EvalSymlinks Sanitize Rel"),
    escaping={
        "EscapeString": HTML, "HTMLEscapeString": HTML, "HTMLEscaper": HTML,
        "JSEscapeString": HTML, "Marshal": HTML,
        "QueryEscape": HTML | URL | PATH | SQL | REDIRECT,
        "PathEscape": HTML | URL | PATH | SQL | REDIRECT,
        "Base": PATH, "Ext": PATH,
        "QuoteIdentifier": SQL, "QuoteLiteral": SQL, "Quote": SHELL, "EscapeFilter": QUERY,
    },
    checking=words("MatchString Match Contains ContainsAny HasPrefix HasSuffix EqualFold "
                   "Index IsLocal ParseIP"),
    adding=words("WriteString WriteByte WriteRune Add"),
    signing=("hmac.New()",),
    random={
        "math/rand.": RANDOM, "math/rand/v2.": RANDOM, "crypto/rand.": STRONG_RANDOM,
        "uuid.": STRONG_RANDOM,
    },
)
_HEADERS = frozenset(("if", "for", "switch", "select", "else"))
_VERSION = re.compile(r"v\d{1,4}$")
# What the last value of a call is normally called. It is not input itself.
_NOT_VALUES = frozenset(("err", "ok", "_"))


class _GoReader(Reader):
    spec = _SPEC
    syntax = Syntax(quotes="\"'`")
    has_new = False

    # Statements

    def statement(self, tokens: Sequence[Token], index: int) -> int:
        token = tokens[index]
        if token.is_symbol(";", ","):
            return index + 1
        if token.is_group("{"):
            self.nested(token)
            return index + 1
        word = token.value if token.kind == NAME else ""
        if word in _HEADERS:
            return self._header(tokens, index + 1)
        if word == "func":
            return self._function(tokens, index)
        if word in ("go", "defer"):
            return index + 1
        if word == "case":
            end = index + 1
            while end < len(tokens) and not tokens[end].is_symbol(":"):
                end += 1
            for part in split(tokens[index + 1 : end], ","):
                self.assignment(part)
            return end + 1
        if word == "default":
            return index + 2
        end = self._line_end(tokens, index)
        line = tokens[index:end]
        if word == "import":
            self._import(line[1:])
        elif word in ("type", "package"):
            pass
        elif word in ("var", "const"):
            if len(line) > 1 and line[1].is_group("("):
                rest = line[1].parts
                start = 0
                while start < len(rest):
                    after = max(self._line_end(rest, start), start + 1)
                    self._declaration(rest[start:after])
                    start = after
            else:
                self._declaration(line[1:])
        elif word == "return":
            for part in split(line[1:], ","):
                self.returned(self.expression(part), token.start)
        else:
            self._line(line)
        return end

    def _line_end(self, tokens: Sequence[Token], index: int) -> int:
        end = index + 1
        while end < len(tokens) and not tokens[end].is_symbol(";"):
            before = tokens[end - 1]
            if tokens[end].is_first and (
                before.kind != SYMBOL or before.value in ("++", "--")
            ):
                break
            end += 1
        return end

    def _header(self, tokens: Sequence[Token], index: int) -> int:
        """Read what is between if, for or switch and its block."""
        end = index
        while end < len(tokens) and not tokens[end].is_group("{"):
            if tokens[end].is_name("if", "for", "switch") and end == index:
                return end  # else if
            end += 1
        for part in split(tokens[index:end], ";"):
            at = next((i for i, token in enumerate(part) if token.is_name("range")), -1)
            if at >= 0:
                value = self.expression(part[at + 1 :])
                names = list(split(part[:at], ",", ":=", "="))
                if len(names) > 1:  # the first one is only the position
                    self.assign(names[1], Value(value.flags), "=")
            else:
                self._line(part)
        return end

    def _line(self, line: Sequence[Token]) -> None:
        at = find_symbol(line, ":=", "=")
        if at < 0:
            for part in split(line, ","):
                self.assignment(part)
            return
        targets = list(split(line[:at], ","))
        values = [self.expression(part) for part in split(line[at + 1 :], ",")]
        for position, target in enumerate(targets):
            if not values:
                break
            is_pair = len(values) == len(targets)
            value = values[position if is_pair else 0]
            if not is_pair and position:
                value = Value() if target[-1].value in _NOT_VALUES else Value(value.flags)
            self.assign(target, value, "=")

    def _declaration(self, line: Sequence[Token]) -> None:
        """Read name type = value."""
        at = find_symbol(line, "=")
        if at < 0:
            if len(line) > 1 and line[0].kind == NAME:
                path = self.spec.types.get(_type_name(line[1:]), _type_name(line[1:]))
                self.bind(line[0].value, 0, path, line[0].start)
            return
        names = []
        for part in split(line[:at], ","):
            names += [*part[:1], Token(SYMBOL, ",", part[0].start)]
        self._line([*names[:-1], *line[at:]])

    def _import(self, line: Sequence[Token]) -> None:
        if len(line) == 1 and line[0].is_group("("):
            line = line[0].parts
        alias = ""
        for token in line:
            if token.kind == NAME:
                alias = token.value
            elif token.kind == STRING:
                parts = token.value.split("/")
                if len(parts) > 1 and _VERSION.match(parts[-1]) and parts[0] != "math":
                    parts.pop()
                name = parts[-1]
                if parts[:2] == ["math", "rand"]:
                    name = "rand"
                is_ambiguous = token.value in ("math/rand", "math/rand/v2", "crypto/rand",
                                               "text/template")
                path = token.value if is_ambiguous else name
                self.scope.values[alias or name] = (0, path, token.start)
                alias = ""

    def _function(self, tokens: Sequence[Token], index: int) -> int:
        """Read func name(a int) {...} or func (r *Type) name(a int) {...}."""
        at = index + 1
        if at < len(tokens) and tokens[at].is_group("("):
            if at + 1 < len(tokens) and tokens[at + 1].kind == NAME:
                at += 1
        name = tokens[at].value if at < len(tokens) and tokens[at].kind == NAME else ""
        while at < len(tokens) and not tokens[at].is_group("("):
            if tokens[at].is_group("{"):
                return at
            at += 1
        if at >= len(tokens):
            return at
        end = at + 1
        while end < len(tokens) and not tokens[end].is_group("{"):
            if tokens[end].is_first:  # a function without a body
                return end
            end += 1
        # func() interface{} {...} has its body in the second braces.
        while end + 1 < len(tokens) and tokens[end + 1].is_group("{") and (
            tokens[end - 1].is_name("interface", "struct")
        ):
            end += 1
        if end < len(tokens):
            scope = Scope(self.scope, name)
            self.parameters(tokens[at], scope, False)
            self.body(tokens[end].parts, tokens[at].start, scope)
        return end + 1

    def parameters(self, group: Token | None, scope: Scope, is_input: bool) -> None:
        waiting: list[Token] = []  # names whose type comes later, as in a, b string
        for part in split(group.parts if group else (), ","):
            if part[0].kind != NAME:
                continue
            waiting.append(part[0])
            if len(part) > 1:
                type_name = _type_name(part[1:])
                for name in waiting:
                    path = self.spec.types.get(type_name, "")
                    scope.values[name.value] = (0, path, name.start)
                waiting = []

    # Expressions

    def is_arrow(self, tokens: Sequence[Token], index: int) -> bool:
        return False

    def has_initializer(self, value: Value) -> bool:
        return True  # Type{...}. The header of an if or for is cut off before {

    def item(self, value: Value, group: Token) -> Value:
        if len(group.parts) == 1 and group.parts[0].kind == NAME:
            # Looking a value up in a map is the usual way to check it.
            self.scope.checked.add(group.parts[0].value)
        return super().item(value, group)

    def primary(self, tokens: Sequence[Token], index: int) -> tuple[Value, int]:
        token = tokens[index]
        if token.is_name("func"):
            return Value(), self._function(tokens, index)
        if token.is_name("struct", "interface") and index + 1 < len(tokens):
            return Value(), index + 2
        if token.is_name("map", "chan") and index + 1 < len(tokens):
            index += 2 if tokens[index + 1].is_group("[") else 1
            return self._type(tokens, index)
        if token.is_group("["):  # []string{...} or []byte(a)
            return self._type(tokens, index + 1)
        return super().primary(tokens, index)

    def _type(self, tokens: Sequence[Token], index: int) -> tuple[Value, int]:
        while index < len(tokens) and (
            tokens[index].is_group("[") or tokens[index].is_symbol("*")
        ):
            index += 1
        if index < len(tokens) and tokens[index].kind == NAME:
            return super().primary(tokens, index)
        return Value(), index


def _type_name(tokens: Sequence[Token]) -> str:
    return "".join(
        token.value for token in tokens if token.kind == NAME or token.is_symbol("."))[:99]


def _check(text: str, path: str) -> list[tuple[int, str, bool]]:
    return _GoReader(path).find(text)


GO = Language(
    name="Go", suffixes=(".go",), rules_file="go.toml", check=_check, skipped=(".pb.go",)
)
