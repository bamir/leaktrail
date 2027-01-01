"""Checks for JavaScript and TypeScript, including React."""

import re
from collections.abc import Callable, Sequence

from leaktrail.detectors.code.braces import BraceReader
from leaktrail.detectors.code.engine import (
    BROWSER, CODE, FIXED_HOST, FIXED_PATH, HTML, HTML_TEXT, INPUT, PASSWORD, PATH, QUERY,
    RANDOM, RECEIVER, REDIRECT, REGEX, SHELL, SQL, STRONG_RANDOM, SURE, URL, Call, Risk,
    Scope, Setting, Sink, Spec, Value, allows_origin, by_word, find_symbol, is_query, may_be,
    split, words,
)
from leaktrail.detectors.code.language import Language
from leaktrail.detectors.code.lexer import GROUP, NAME, STRING, SYMBOL, Syntax, Token

_ON_THIS_SITE = INPUT & ~(URL | REDIRECT)  # always starts with a slash or this host


def _runs_shell(call: Call) -> bool:
    if call.uses_shell():
        return True
    for options in call.arguments[1:]:
        shell = options.keys.get("shell")
        if shell is not None and shell.text != "false":
            return True
    return False


def _has_no_root(call: Call) -> bool:
    return not any("root" in options.keys for options in call.arguments[1:])


def _is_page(call: Call) -> bool | None:
    """Express sends a text as HTML, but an object as JSON."""
    value = call.arguments[0]
    if value.flags & HTML_TEXT:
        return True
    is_whole = value.path.startswith("@request.") and value.path.count(".") == 1
    return False if is_whole or value.path.endswith("()") else None


def _has_tag(call: Call) -> bool:
    return bool(call.arguments[0].flags & HTML_TEXT)


_WEAK_CIPHER = re.compile(r"(?i)^(?:des[3x]?|rc2|rc4|bf|blowfish)\b|-ecb$")


def _has_weak_cipher(call: Call) -> bool:
    return bool(call.arguments and _WEAK_CIPHER.search(call.arguments[0].literal or ""))


def _accepts_unsigned(call: Call) -> bool:
    for options in call.arguments[1:]:
        algorithms = options.keys.get("algorithms")
        if algorithms and "none" in [text.lower() for text in algorithms.texts]:
            return True
    return False


def _saves_body(argument: int) -> Callable[[Call], bool | None]:
    """Whether everything that was sent is saved, and not fields chosen by name."""

    def check(call: Call) -> bool | None:
        value = call.argument(argument)
        # Something may have checked the fields before this function.
        return None if value is not None and value.path == "@request.body" else False

    return check


def _creates_from_body(call: Call) -> bool | None:
    is_model = call.value.text.rpartition(".")[0].rpartition(".")[2][:1].isupper()
    return _saves_body(0)(call) if is_model else False


_FILES = words(
    "readFile readFileSync writeFile writeFileSync appendFile appendFileSync "
    "createReadStream createWriteStream unlink unlinkSync rm rmSync rmdir rmdirSync "
    "mkdir mkdirSync readdir readdirSync open openSync copyFile copyFileSync rename "
    "renameSync"
)
_REQUESTS = words("get post put patch delete head request")

_SINKS = by_word([
    *(Sink(f"*.{name}", SQL, "sql-injection", when=is_query)
      for name in words("query execute exec run all get raw prepare unsafe")),
    *(Sink(f"*.{name}", SQL, "sql-injection")
      for name in words("$queryRawUnsafe $executeRawUnsafe whereRaw orWhereRaw orderByRaw "
                        "havingRaw groupByRaw joinRaw")),
    Sink("=eval", CODE, "code-injection"),
    Sink("=new Function", CODE, "code-injection", -2),
    Sink("=Function", CODE, "code-injection", -2),
    Sink("=setTimeout", CODE, "code-injection",
         when=lambda call: bool(call.arguments[0].literal or call.arguments[0].text)),
    *(Sink(f"vm.{name}", CODE, "code-injection")
      for name in words("runInContext runInNewContext runInThisContext")),
    Sink("node-serialize.unserialize", CODE, "code-injection"),
    *(Sink(f"child_process.{name}", SHELL, "command-injection")
      for name in words("exec execSync")),
    *(Sink(f"child_process.{name}", SHELL, "command-injection")
      for name in words("spawn spawnSync execFile execFileSync")),
    *(Sink(f"child_process.{name}", SHELL, "command-injection", 1, when=_runs_shell)
      for name in words("spawn spawnSync execFile execFileSync")),
    *(Sink(f"fs.{name}", PATH, "path-traversal") for name in _FILES),
    *(Sink(f"fs.{name}", PATH, "path-traversal", 1)
      for name in words("copyFile copyFileSync rename renameSync")),
    Sink("*.sendFile", PATH, "path-traversal", when=_has_no_root),
    Sink("@response.download", PATH, "path-traversal", when=_has_no_root),
    Sink("=fetch", URL, "ssrf"),
    Sink("=axios", URL, "ssrf"),
    Sink("=got", URL, "ssrf"),
    Sink("=request", URL, "ssrf"),
    *(Sink(f"={client}.{name}", URL, "ssrf")
      for client in ("axios", "got", "http", "https", "request", "needle", "superagent",
                     "undici")
      for name in _REQUESTS),
    Sink("@response.send", HTML, "xss", when=_is_page),
    Sink("@response.write", HTML, "xss", when=_has_tag),
    Sink("@response.end", HTML, "xss", when=_has_tag),
    Sink("document.write", HTML, "xss"),
    Sink("document.writeln", HTML, "xss"),
    Sink("*.insertAdjacentHTML", HTML, "xss", 1),
    Sink("*.createContextualFragment", HTML, "xss"),
    *(Sink(f"*$().{name}", HTML, "xss") for name in words("html append prepend after before")),
    Sink("@response.redirect", REDIRECT, "open-redirect"),
    Sink("@response.redirect", REDIRECT, "open-redirect", 1),
    Sink("NextResponse.redirect", REDIRECT, "open-redirect"),
    Sink("location.assign", REDIRECT, "open-redirect"),
    Sink("location.replace", REDIRECT, "open-redirect"),
    Sink("window.open", REDIRECT, "open-redirect"),
    Sink("crypto.createHash().update", PASSWORD, "weak-password-hash"),
    *(Sink(f"={name}", PASSWORD, "weak-password-hash") for name in words("md5 sha1 sha256")),
    Sink("=new RegExp", REGEX, "regex-injection"),
    Sink("=RegExp", REGEX, "regex-injection"),
    *(Sink(path, CODE, "template-injection") for path in (
        "ejs.render", "ejs.compile", "pug.render", "pug.compile", "handlebars.compile",
        "Handlebars.compile", "nunjucks.renderString", "lodash.template", "_.template")),
    *(Sink(f"xpath.{name}", QUERY, "xpath-injection") for name in words("select select1 evaluate")),
    # Reading a token without checking it is fine, as long as it is checked later.
    *(Sink(f"{name}.decode", CODE, "jwt-not-verified", when=may_be)
      for name in ("jsonwebtoken", "jwt")),
    Sink("*.create", CODE, "mass-assignment", when=_creates_from_body),
    *(Sink(f"*.{name}", CODE, "mass-assignment", 1, when=_saves_body(1))
      for name in words("findByIdAndUpdate findOneAndUpdate updateOne")),
    Sink("Object.assign", CODE, "mass-assignment", 1, when=_saves_body(1)),
    *(Sink(f"@response.{name}", URL, "cors-any-site", 1, when=allows_origin)
      for name in words("setHeader header set append")),
])

_RISKS = by_word([
    Risk("crypto.createCipheriv", "weak-encryption", _has_weak_cipher),
    Risk("crypto.createCipher", "weak-encryption"),
    *(Risk(f"CryptoJS.{name}.encrypt", "weak-encryption") for name in words("DES TripleDES RC4")),
    Risk("jsonwebtoken.verify", "jwt-not-verified", _accepts_unsigned),
    Risk("jwt.verify", "jwt-not-verified", _accepts_unsigned),
])
# Methods of MongoDB and Mongoose whose first argument chooses the records.
_FINDERS = words(
    "find findOne findOneAndUpdate findOneAndDelete findOneAndReplace updateOne updateMany "
    "deleteOne deleteMany countDocuments"
)
_SENT_OBJECTS = ("@request.body.", "@request.query.")

_ASSIGNED = by_word([
    Sink("*.innerHTML", HTML, "xss"),
    Sink("*.outerHTML", HTML, "xss"),
    Sink("*.srcdoc", HTML, "xss"),
    Sink("location.href", REDIRECT, "open-redirect"),
    Sink("=location", REDIRECT, "open-redirect"),
    Sink("=window.location", REDIRECT, "open-redirect"),
    Sink("*.$where", CODE, "nosql-injection"),
])

_SPEC = Spec(
    prefix="js",
    names={
        "req": "@request", "request": "@request", "res": "@response",
        "response": "@response", "reply": "@response", "ctx": "@context",
        "searchParams": "@search",
    },
    types={
        "Request": "@request", "NextRequest": "@request", "NextApiRequest": "@request",
        "FastifyRequest": "@request", "IncomingMessage": "@request",
        "Response": "@response", "NextApiResponse": "@response",
        "FastifyReply": "@response",
    },
    aliases={
        "this.request": "@request", "this.req": "@request", "@context.request": "@request",
        "@context.req": "@request", "@context.query": "@request.query",
        "@context.params": "@request.params", "this.ctx": "@context",
        "window.location": "location", "document.location": "location",
        "globalThis.location": "location", "self.location": "location",
        "window.crypto": "crypto", "globalThis.crypto": "crypto", "fs.promises": "fs", "@request.nextUrl": "@request.url",
        "useSearchParams()[]": "@search",
    },
    sources={
        **dict.fromkeys(
            ("@request.query", "@request.body", "@request.params", "@request.cookies",
             "@request.headers", "@request.rawBody", "@request.files", "@request.file",
             "@request.param()", "@request.get()", "@request.header()", "@request.json()",
             "@request.text()", "@request.formData()", "@event.queryStringParameters",
             "event.queryStringParameters", "event.pathParameters", "event.body",
             "getQuery()", "readBody()"), INPUT),
        **dict.fromkeys(("@request.url", "@request.originalUrl", "@request.path"),
                        _ON_THIS_SITE & ~PATH),
        "@search.get()": BROWSER,
        "useParams()": BROWSER, "useQuery()": 0,
        "router.query": BROWSER, "useRouter().query": BROWSER,
        "props.match.params": BROWSER, "this.props.match.params": BROWSER,
        "location.href": BROWSER | FIXED_HOST,
        "location.search": BROWSER | FIXED_PATH, "location.hash": BROWSER | FIXED_PATH,
        "useLocation().search": BROWSER | FIXED_PATH,
        "document.URL": BROWSER | FIXED_HOST, "document.documentURI": BROWSER | FIXED_HOST,
        "document.referrer": BROWSER & ~REDIRECT, "window.name": BROWSER,
    },
    sinks=_SINKS,
    assigned=_ASSIGNED,
    risks=_RISKS,
    settings={
        "rejectUnauthorized": Setting("tls-check-disabled", ("false", "0")),
        "strictSSL": Setting("tls-check-disabled", ("false",)),
        "insecureSkipTlsVerify": Setting("tls-check-disabled", ("true",)),
        "NODE_TLS_REJECT_UNAUTHORIZED": Setting("tls-check-disabled", ("0",)),
        "mode": Setting("weak-encryption", ("cryptojs.mode.ecb",)),
        "minVersion": Setting("old-tls", ("tlsv1", "tlsv1.1")),
        "secureProtocol": Setting(
            "old-tls", ("sslv2_method", "sslv3_method", "tlsv1_method", "tlsv1_1_method")),
        "httpOnly": Setting("insecure-cookie", ("false",), is_sure=False),
        "noent": Setting("xxe", ("true",), is_sure=False),
        "nodeIntegration": Setting("electron-unsafe-window", ("true",)),
        "contextIsolation": Setting("electron-unsafe-window", ("false",)),
        "webSecurity": Setting("electron-unsafe-window", ("false",)),
    },
    passing=words(
        "trim trimStart trimEnd toLowerCase toUpperCase toString String concat join split "
        "slice substring substr at charAt pop shift reverse sort filter map flat find repeat "
        "padStart padEnd normalize get getAll decodeURIComponent decodeURI unescape atob parse "
        "resolve format from values entries keys assign useState useMemo promisify "
        "Buffer update digest all text json fromEntries"
    ) | {"new URL", "new URLSearchParams", "new String", "new Array", "new Set"},
    keeps_start=words("URL trim trimStart trimEnd toString String concat toLowerCase"),
    cleaning=words("replace replaceAll match normalize sanitize clean stripTags"),
    escaping={
        **dict.fromkeys(
            ("encodeURIComponent",), HTML | URL | PATH | SQL | REDIRECT),
        "encodeURI": HTML,
        **dict.fromkeys(
            ("escapeHtml", "escapeHTML", "sanitizeHtml", "sanitizeHTML",
             "htmlEscape", "encode", "xss", "he", "stringify"), HTML),
        "escape": HTML | SQL, "escapeId": SQL, "escapeLiteral": SQL, "escapeIdentifier": SQL,
        "basename": PATH, "quote": SHELL,
        **dict.fromkeys(words("escapeRegExp escapeRegex escapeStringRegexp"), REGEX),
    },
    checking=words(
        "test includes has startsWith endsWith indexOf hasOwnProperty isInteger isNaN "
        "isUUID isURL search some every equals"
    ),
    adding=words("push append unshift add set"),
    random={
        "Math.random()": RANDOM, "crypto.random": STRONG_RANDOM,
        "crypto.getRandom": STRONG_RANDOM, "uuid": STRONG_RANDOM,
        "nanoid": STRONG_RANDOM,
    },
    signing=("crypto.createHmac()",),
)
_MODULES = {
    "fs/promises": "fs", "fs-extra": "fs", "graceful-fs": "fs", "node-fetch": "fetch",
    "cross-fetch": "fetch", "isomorphic-fetch": "fetch", "request-promise": "request",
}
# What cleans HTML well enough for dangerouslySetInnerHTML.
_CLEANS_HTML = ("sanitiz", "purif", "escape", "clean", "stringify", "highlight", "katex")
# Without a line break rule, these would continue the line before them.
_CONTINUES = frozenset(("instanceof", "in", "as", "of", "satisfies"))
_OPERATORS = frozenset(("typeof", "instanceof", "in", "as", "satisfies"))
# Parameters with these decorators come from the request, in NestJS.
_SENT = ("Query", "Param", "Body", "Headers")
_LINK_ATTRIBUTES = frozenset(("href", "action", "formAction", "xlinkHref"))


class _JavaScriptReader(BraceReader):
    spec = _SPEC

    def __init__(self, path: str) -> None:
        super().__init__(path)
        is_typescript = path.lower().endswith((".ts", ".mts", ".cts"))
        self.syntax = Syntax(
            quotes="\"'`", has_regex=True, has_jsx=not is_typescript, has_generics=True
        )

    def ends_before(self, tokens: Sequence[Token], index: int) -> bool:
        token, before = tokens[index], tokens[index - 1]
        if not token.is_first or before.kind == SYMBOL and before.value not in ("++", "--"):
            return False
        if before.is_name(*_OPERATORS, "return", "new", "await", "case", "extends"):
            return before.value == "return"
        if token.kind == SYMBOL:
            return token.value in ("!", "@", "++", "--", "~")
        if token.kind == NAME:
            return token.value not in _CONTINUES
        return not token.is_group("(", "[", '"') and not (
            token.is_group("{") and before.is_group("("))

    def statement(self, tokens: Sequence[Token], index: int) -> int:
        token = tokens[index]
        following = tokens[index + 1] if index + 1 < len(tokens) else None
        if token.is_name("import") and following and not following.is_group("("):
            return self._import(tokens, index + 1)
        if token.is_name("type", "declare") and following and following.kind == NAME:
            if token.value == "type" and not following.is_first:
                return self._skip_type_definition(tokens, index + 2)
        return super().statement(tokens, index)

    def _skip_type_definition(self, tokens: Sequence[Token], index: int) -> int:
        while index < len(tokens) and not tokens[index].is_symbol(";"):
            if self.ends_before(tokens, index):
                break
            index += 1
        return index

    def _import(self, tokens: Sequence[Token], index: int) -> int:
        """Read import a, {b as c}, * as d from "module"."""
        names: list[tuple[str, str, int]] = []
        end = index
        while end < len(tokens) and tokens[end].kind != STRING:
            token = tokens[end]
            if token.is_symbol(";", "="):
                return end + 1
            if token.is_group("{"):
                for part in split(token.parts, ","):
                    part = [word for word in part if word.kind == NAME]
                    if part and part[0].value == "type":
                        part = part[1:]
                    if part:
                        names.append((part[-1].value, part[0].value, part[0].start))
            elif token.kind == NAME and token.value not in ("from", "as", "type"):
                names.append((token.value, "default", token.start))
            end += 1
        if end < len(tokens):
            module = _module(tokens[end].value)
            for name, member, start in names:
                path = module if member == "default" else f"{module}.{member}"
                self.scope.values[name] = (0, _SPEC.aliases.get(path, path), start)
        return end + 1

    def is_operator(self, token: Token) -> bool:
        return token.kind == NAME and token.value in _OPERATORS

    def unary_plus(self) -> int:
        return 0  # +value is a number

    def tagged(self, value: Value, template: Token) -> Value:
        if value.text == "String.raw":
            return self.template(template)
        return Value()

    def parameters(self, group: Token | None, scope: Scope, is_input: bool) -> None:
        if group is None:
            return
        parts = list(split(group.parts, ","))
        for index, part in enumerate(parts):
            part = [token for token in part if not token.is_symbol("...")]
            is_sent = False
            while len(part) > 2 and part[0].is_symbol("@"):  # @Query("id") id: string
                has_call = part[2].is_group("(")
                is_sent |= part[1].is_name(*_SENT) and not (has_call and any(
                    token.kind == NAME and token.value.startswith("Parse")
                    for token in part[2].parts  # ParseIntPipe
                ))
                part = part[2 + has_call :]
            while len(part) > 1 and part[0].is_name("private", "public", "readonly", "protected"):
                part = part[1:]
            if not part:
                continue
            colon = find_symbol(part, ":", "?:")
            type_name = ""
            if colon > 0:
                type_name = next((t.value for t in part[colon:] if t.kind == NAME), "")
            if part[0].kind == NAME:
                name = part[0].value
                path = self.spec.types.get(type_name, "")
                if type_name and not path and name in ("request", "response", "ctx"):
                    path = name  # it has a type that is not a web request
                if not type_name:
                    path = self.spec.names.get(name, "")
                flags = INPUT if is_sent and type_name not in ("number", "boolean") else 0
                scope.values[name] = (flags, "" if flags else path, part[0].start)
            elif part[0].is_group("{"):
                whole = Value()
                after = parts[index + 1][0].value if index + 1 < len(parts) else ""
                if type_name in self.spec.types:
                    whole.path = self.spec.types[type_name]
                elif self.spec.names.get(after) == "@response":
                    whole.path = "@request"
                outer, self.scope = self.scope, scope
                self.unpack(part[0], whole)
                for name in ("searchParams", "params"):
                    if name in scope.values and not scope.values[name][1].startswith("@"):
                        del scope.values[name]
                self.scope = outer

    def member(self, value: Value, name: str) -> Value:
        # searchParams.name is the plain object that pages of Next.js get.
        if value.path == "@search" and name not in ("get", "getAll", "has", "toString", "set"):
            part = super().member(value, name)
            part.flags |= BROWSER
            return part
        part = super().member(value, name)
        if name == "href":  # new URL(location.href).href is still on this site
            part.flags |= value.flags & (FIXED_HOST | FIXED_PATH)
        return part

    def unpack(self, pattern: Token, value: Value) -> None:
        if pattern.value == "[" and value.path == "useSearchParams()":
            value.path = ""
            super().unpack(pattern, value)
            for token in pattern.parts[:1]:
                if token.kind == NAME:
                    self.scope.values[token.value] = (0, "@search", token.start)
            return
        super().unpack(pattern, value)

    def special(self, call: Call, start: int) -> Value | None:
        path, arguments = call.value.path, call.arguments
        first = arguments[0] if arguments else None
        if call.value.word == "text" and first and call.value.text.startswith(
            ("$(", "jQuery(")
        ):
            return Value()  # jQuery escapes it
        if path in ("require", "import") and first and first.literal is not None:
            result = Value()
            result.path = result.text = _module(first.literal)
            return result
        if path == "eval" and first and first.literal is None and not first.flags & CODE:
            self.report("eval", start, 0)
        if path in ("promisify", "util.promisify") and first:
            return first
        if call.value.word in _FINDERS and first and any(
            value.path.startswith(_SENT_OBJECTS) and not value.path.endswith("()")
            and value.flags & SURE for value in first.keys.values()
        ):
            self.report("nosql-injection", start, 0)
        if path == "cors" and first and all(
            first.keys[key].text == "true" if key in first.keys else False
            for key in ("origin", "credentials")
        ):
            self.report("cors-any-site", start, SURE)
        if call.value.word in ("axios", "request", "ajax", "got") and first and first.keys:
            for key in ("url", "uri", "baseURL"):
                if key in first.keys and path in ("axios", "request", "got", "axios.request"):
                    self.check(URL, "ssrf", start, first.keys[key].flags)
            return Value()
        return None

    def attribute(self, name: str, value: Value, start: int) -> None:
        if name == "dangerouslySetInnerHTML":
            html = value.keys.get("__html")
            if html is None:
                return
            if html.flags & HTML:
                self.report("xss", start, html.flags)
            elif html.literal is None and not any(
                word in html.text.lower() for word in _CLEANS_HTML
            ) and html.names:
                self.report("unescaped-html", start, 0)
        elif name in _LINK_ATTRIBUTES:
            # A link can start with javascript:.
            self.check(REDIRECT, "xss", start, value.flags)


def _module(name: str) -> str:
    name = name.removeprefix("node:")
    return _MODULES.get(name, name)


_LONG_LINE = 5000


def _is_built(text: str) -> bool:
    """Whether most of a file is in very long lines, as in the output of webpack."""
    lengths = (len(line) for line in text.splitlines())
    return sum(length for length in lengths if length > _LONG_LINE) > len(text) / 2


def _check(text: str, path: str) -> list[tuple[int, str, bool]]:
    if _is_built(text):
        return []
    return _JavaScriptReader(path).find(text)


JAVASCRIPT = Language(
    name="JavaScript",
    suffixes=(".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"),
    rules_file="javascript.toml",
    check=_check,
    skipped=(".min.js", ".min.mjs", ".min.cjs", ".d.ts", ".d.mts", ".d.cts"),
)
