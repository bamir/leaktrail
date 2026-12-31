"""Checks for C#, the main language of .NET."""

from collections.abc import Sequence

from leaktrail.detectors.code.braces import BraceReader
from leaktrail.detectors.code.engine import (
    ANY, CODE, HTML, HTML_TEXT, INPUT, NUMBERS, PASSWORD, PATH, QUERY, RANDOM, REDIRECT,
    REGEX, SHELL, SQL, STRONG_RANDOM, SURE, URL, Call, Risk, Scope, Setting, Sink, Spec,
    Value, allows_origin, by_word, find_symbol, is_query, split, words,
)
from leaktrail.detectors.code.language import Language
from leaktrail.detectors.code.lexer import NAME, Syntax, Token

_ON_THIS_SITE = INPUT & ~(URL | REDIRECT)  # always starts with a slash or this host


def _is_web_client(call: Call) -> bool:
    receiver = (call.value.text + call.value.path).lower()
    return any(word in receiver for word in ("http", "client", "web"))


def _is_html(call: Call) -> bool:
    return any("html" in (argument.literal or "") for argument in call.arguments[1:])


def _is_file_name(call: Call) -> bool:
    """A StreamReader can also read a stream, such as the body of the request."""
    return not call.arguments[0].path.endswith(("Body", "Stream", "Stream()"))


def _has_tag(call: Call) -> bool:
    return bool(call.arguments and call.arguments[0].flags & HTML_TEXT)


def _is_reflected(call: Call) -> bool:
    return bool(call.arguments[0].flags & SURE)


_UNSAFE_LOADERS = words(
    "BinaryFormatter SoapFormatter LosFormatter ObjectStateFormatter NetDataContractSerializer"
)
_COMMANDS = words(
    "SqlCommand MySqlCommand NpgsqlCommand SqliteCommand SQLiteCommand OracleCommand "
    "OleDbCommand OdbcCommand SqlDataAdapter MySqlDataAdapter"
)

_SINKS = by_word([
    *(Sink(f"new {name}", SQL, "sql-injection") for name in _COMMANDS),
    *(Sink(f"*.{name}", SQL, "sql-injection")
      for name in words("FromSqlRaw ExecuteSqlRaw ExecuteSqlRawAsync SqlQueryRaw "
                        "ExecuteSqlCommand ExecuteSqlCommandAsync")),
    *(Sink(f"*.{name}", SQL, "sql-injection", 0, "sql", is_query)
      for name in words("Query QueryAsync QueryFirst QueryFirstAsync QueryFirstOrDefault "
                        "QueryFirstOrDefaultAsync QuerySingle QuerySingleAsync "
                        "QuerySingleOrDefault QuerySingleOrDefaultAsync QueryMultiple "
                        "QueryMultipleAsync Execute ExecuteAsync ExecuteScalar "
                        "ExecuteScalarAsync ExecuteReader ExecuteReaderAsync SqlQuery "
                        "ExecuteQuery")),
    *(Sink(f"CSharpScript.{name}", CODE, "code-injection")
      for name in words("EvaluateAsync RunAsync Create")),
    Sink("Process.Start", SHELL, "command-injection"),
    Sink("new ProcessStartInfo", SHELL, "command-injection"),
    *(Sink(name, SHELL, "command-injection", 1,
           when=lambda call: call.uses_shell() or None)
      for name in ("Process.Start", "new ProcessStartInfo")),
    *(Sink(f"File.{name}", PATH, "path-traversal")
      for name in words("ReadAllText ReadAllTextAsync ReadAllBytes ReadAllBytesAsync "
                        "ReadAllLines ReadAllLinesAsync ReadLines Open OpenRead OpenText "
                        "OpenWrite Create Delete WriteAllText WriteAllTextAsync "
                        "WriteAllBytes WriteAllBytesAsync WriteAllLines AppendAllText "
                        "Copy Move")),
    *(Sink(f"File.{name}", PATH, "path-traversal", 1) for name in words("Copy Move")),
    *(Sink(f"Directory.{name}", PATH, "path-traversal")
      for name in words("GetFiles EnumerateFiles GetDirectories Delete CreateDirectory")),
    *(Sink(f"new {name}", PATH, "path-traversal")
      for name in words("FileStream StreamWriter")),
    Sink("new StreamReader", PATH, "path-traversal", when=_is_file_name),
    Sink("PhysicalFile", PATH, "path-traversal"),
    *(Sink(f"*.{name}", URL, "ssrf", when=_is_web_client)
      for name in words("GetAsync GetStringAsync GetStreamAsync GetByteArrayAsync PostAsync "
                        "PutAsync DeleteAsync PatchAsync GetFromJsonAsync PostAsJsonAsync "
                        "DownloadString DownloadData DownloadFile DownloadStringTaskAsync "
                        "OpenRead")),
    Sink("WebRequest.Create", URL, "ssrf"),
    Sink("HttpWebRequest.Create", URL, "ssrf"),
    Sink("new HttpRequestMessage", URL, "ssrf", 1),
    Sink("Html.Raw", HTML, "xss"),
    Sink("new HtmlString", HTML, "xss"),
    Sink("new MarkupString", HTML, "xss"),
    Sink("MvcHtmlString.Create", HTML, "xss"),
    Sink("@response.Write", HTML, "xss"),
    Sink("@response.WriteAsync", HTML, "xss", when=_has_tag),
    Sink("=Content", HTML, "xss", when=_is_html),
    Sink("Results.Content", HTML, "xss", when=_is_html),
    *(Sink(f"={name}", REDIRECT, "open-redirect")
      for name in words("Redirect RedirectPermanent")),
    Sink("@response.Redirect", REDIRECT, "open-redirect"),
    Sink("Results.Redirect", REDIRECT, "open-redirect"),
    *(Sink(f"{name}.HashData", PASSWORD, "weak-password-hash")
      for name in words("MD5 SHA1 SHA256 SHA384 SHA512")),
    *(Sink(f"{maker}.ComputeHash", PASSWORD, "weak-password-hash")
      for name in words("MD5 SHA1 SHA256 SHA384 SHA512")
      for maker in (f"{name}.Create()", f"new {name}Managed()",
                    f"new {name}CryptoServiceProvider()")),
    Sink("new Regex", REGEX, "regex-injection"),
    *(Sink(f"Regex.{name}", REGEX, "regex-injection", 1)
      for name in words("IsMatch Match Matches Replace Split")),
    Sink("new DirectorySearcher", QUERY, "ldap-injection", ANY),
    Sink("new SearchRequest", QUERY, "ldap-injection", 1),
    *(Sink(f"*.{name}", QUERY, "xpath-injection")
      for name in words("SelectNodes SelectSingleNode XPathSelectElement XPathSelectElements "
                        "XPathEvaluate")),
    *(Sink(f"*.Headers.{name}", URL, "cors-any-site", 1, when=allows_origin)
      for name in words("Add Append")),
    Sink("@response.AddHeader", URL, "cors-any-site", 1, when=allows_origin),
])

_OLD_VERSIONS = ("ssl2", "ssl3", "tls", "tls11")
_RISKS = by_word([
    *(Risk(f"{name}.Create", "weak-encryption") for name in words("DES TripleDES RC2")),
    *(Risk(f"new {name}CryptoServiceProvider", "weak-encryption")
      for name in words("DES TripleDES RC2")),
    Risk("*.SetIsOriginAllowed", "cors-any-site", lambda call: any(
        argument.accepts for argument in call.arguments)),
])

_SPEC = Spec(
    prefix="cs",
    names={
        "Request": "@request", "Response": "@response", "HttpContext": "@context",
    },
    types={
        "HttpRequest": "@request", "HttpResponse": "@response", "HttpContext": "@context",
        "HttpRequestBase": "@request", "HttpContextBase": "@context",
        "Random": "new Random()",
    },
    aliases={
        "@context.Request": "@request", "@context.Response": "@response",
        "this.Request": "@request", "this.Response": "@response",
        "HttpContext.Current.Request": "@request", "@context.Current": "@context",
        "_httpContextAccessor.HttpContext": "@context",
    },
    sources={
        **{f"@request.{name}": INPUT for name in words(
            "Query Form QueryString Headers Cookies RouteValues Params InputStream Body Files "
            "UserAgent UrlReferrer Unvalidated []")},
        **{f"@request.{name}": _ON_THIS_SITE & ~PATH
           for name in words("Path RawUrl Url PathInfo")},
    },
    sinks=_SINKS,
    assigned=by_word([
        Sink("*.CommandText", SQL, "sql-injection"),
        Sink("*.Arguments", SHELL, "command-injection", when=lambda call: None),
        # A list on the screen can have a filter too.
        Sink("new DirectorySearcher().Filter", QUERY, "ldap-injection"),
        Sink("*earcher.Filter", QUERY, "ldap-injection"),
        Sink("*.Access-Control-Allow-Origin", URL, "cors-any-site", when=_is_reflected),
    ]),
    risks=_RISKS,
    suspect_names={"IgnoreAntiforgeryToken": "csrf-disabled"},
    risky_names={
        "DangerousAcceptAnyServerCertificateValidator": "tls-check-disabled",
    },
    settings={
        **dict.fromkeys(
            ("ServerCertificateValidationCallback", "ServerCertificateCustomValidationCallback",
             "RemoteCertificateValidationCallback"),
            Setting("tls-check-disabled", ("accepts",))),
        "TrustServerCertificate": Setting("tls-check-disabled", ("true",), is_sure=False),
        "Mode": Setting("weak-encryption", ("ciphermode.ecb",)),
        "SecurityProtocol": Setting(
            "old-tls", tuple(f"securityprotocoltype.{name}" for name in _OLD_VERSIONS)),
        "SslProtocols": Setting(
            "old-tls", tuple(f"sslprotocols.{name}" for name in _OLD_VERSIONS)),
        "XmlResolver": Setting("xxe", ("new xmlurlresolver()",), is_sure=False),
        "RequireSignedTokens": Setting("jwt-not-verified", ("false",)),
        "HttpOnly": Setting("insecure-cookie", ("false",), is_sure=False),
        "TypeNameHandling": Setting(
            "unsafe-deserialization",
            ("typenamehandling.all", "typenamehandling.auto", "typenamehandling.objects",
             "typenamehandling.arrays"), is_sure=False),
    },
    passing=words(
        "Trim TrimStart TrimEnd ToLower ToUpper ToLowerInvariant ToUpperInvariant ToString "
        "Format Concat Join Split Substring GetBytes GetString ToArray ToList First "
        "FirstOrDefault Single SingleOrDefault Last ElementAt Select Where Combine "
        "FromBase64String UrlDecode HtmlDecode UnescapeDataString PadLeft PadRight Insert "
        "ReadToEnd ReadToEndAsync GetValueOrDefault GetValues ToCharArray AsSpan Remove "
        "ToBase64String ToHexString"
    ) | {f"new {name}" for name in (
        "Uri", "StringBuilder", "StreamReader", "String", "MemoryStream", "UriBuilder")},
    keeps_start=words("Trim ToString Format Concat Uri StringBuilder Append"),
    cleaning=words("Replace GetFullPath Sanitize Clean"),
    escaping={
        **dict.fromkeys(words("HtmlEncode HtmlAttributeEncode Encode"), HTML),
        **dict.fromkeys(words("UrlEncode EscapeDataString"),
                        HTML | URL | PATH | SQL | REDIRECT),
        "Serialize": HTML, "SerializeObject": HTML,
        "GetFileName": PATH, "GetFileNameWithoutExtension": PATH, "GetExtension": PATH,
        "QuoteIdentifier": SQL, "Escape": REGEX, "LdapFilterEncode": QUERY,
        "FilterEncode": QUERY,
    },
    checking=words("IsMatch Contains ContainsKey StartsWith EndsWith Equals IndexOf "
                   "TryParse IsLocalUrl IsWellFormedUriString Any All TryGetValue"),
    adding=words("Append AppendLine AppendFormat Add"),
    random={
        "new Random()": RANDOM, "Random.Shared": RANDOM,
        "RandomNumberGenerator": STRONG_RANDOM, "Guid.NewGuid()": STRONG_RANDOM,
        "new RNGCryptoServiceProvider": STRONG_RANDOM,
    },
)
_INPUT_ATTRIBUTES = words("FromQuery FromRoute FromBody FromForm FromHeader")
_ACTIONS = words("HttpGet HttpPost HttpPut HttpDelete HttpPatch HttpHead Route AcceptVerbs")
_RESULTS = words(
    "IActionResult ActionResult ViewResult JsonResult ContentResult FileResult IResult "
    "RedirectResult PartialViewResult HttpResponseMessage IHttpActionResult"
)
_NOT_INPUT = NUMBERS | words("CancellationToken FromServices")


class _CSharpReader(BraceReader):
    spec = _SPEC
    syntax = Syntax(triple_quotes=True, has_generics=True, has_preprocessor=True)
    keyword_symbol = ":"
    is_typed_first = True
    has_expression_bodies = True

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self.is_controller = False

    def statement(self, tokens: Sequence[Token], index: int) -> int:
        if tokens[index].is_name("using") and index + 1 < len(tokens):
            end = self._statement_end(tokens, index)
            if all(
                token.kind == NAME or token.is_symbol(".", "=", "::")
                for token in tokens[index:end]
            ):
                return end  # using System.Text;
        return super().statement(tokens, index)

    def class_body(self, before: Sequence[Token], group: Token) -> None:
        outer = self.is_controller
        self.is_controller = any(
            token.kind == NAME and token.value.endswith(("Controller", "ControllerBase"))
            for token in before
        )
        self._attributes(before)
        super().class_body(before, group)
        self.is_controller = outer

    def _attributes(self, before: Sequence[Token]) -> None:
        for token in before:
            if token.is_group("["):
                for part in token.parts:
                    if part.kind == NAME:
                        self._risky_name(part)

    def gets_input(self, before: Sequence[Token], scope: Scope) -> bool:
        self._attributes(before)
        names = {token.value for token in before if token.kind == NAME}
        for token in before:
            if token.is_group("["):
                names.update(inner.value for inner in token.parts if inner.kind == NAME)
        if names & _ACTIONS:
            return True
        # Generic types are left out by the lexer, so Task may be Task<IActionResult>.
        return self.is_controller and "public" in names and (
            bool(names & _RESULTS) or "Task" in names)

    def handles_requests(self, value: Value) -> bool:
        return value.word in ("MapGet", "MapPost", "MapPut", "MapDelete", "MapPatch")

    def parameters(self, group: Token | None, scope: Scope, is_input: bool) -> None:
        for part in split(group.parts if group else (), ","):
            if (equals := find_symbol(part, "=")) > 0:
                part = part[:equals]
            names = [token.value for token in part if token.kind == NAME]
            for token in part:
                if token.is_group("["):
                    names[:0] = [t.value for t in token.parts if t.kind == NAME]
            if not names:
                continue
            path = self.spec.types.get(names[-2], "") if len(names) > 1 else ""
            has_attribute = bool(_INPUT_ATTRIBUTES.intersection(names))
            is_wanted = has_attribute or is_input and len(names) > 1 and (
                # Other types are often services when there is no attribute.
                not self.is_handler or names[-2] in ("string", "String", "IFormFile"))
            if path or not is_wanted or _NOT_INPUT.intersection(names[:-1]):
                flags = 0
            else:
                flags = INPUT
            scope.values[names[-1]] = (flags, path, part[0].start)

    def item(self, value: Value, group: Token) -> Value:
        if value.path == "@request":  # Request["name"]
            value = self.member(value, "[]")
        return super().item(value, group)

    def special(self, call: Call, start: int) -> Value | None:
        path = call.value.path
        if call.value.word in ("Deserialize", "UnsafeDeserialize", "ReadObject") and any(
            f"new {name}()" in path for name in _UNSAFE_LOADERS
        ):
            flags = call.arguments[0].flags if call.arguments else 0
            self.report("unsafe-deserialization", start, flags)
        return None


def _check(text: str, path: str) -> list[tuple[int, str, bool]]:
    return _CSharpReader(path).find(text)


CSHARP = Language(
    name="C#", suffixes=(".cs",), rules_file="csharp.toml", check=_check,
    skipped=(".designer.cs", ".g.cs", ".generated.cs"),
)
