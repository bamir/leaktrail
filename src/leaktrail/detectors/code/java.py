"""Checks for Java."""

import re
from collections.abc import Sequence

from leaktrail.detectors.code.braces import BraceReader
from leaktrail.detectors.code.engine import (
    ANY, CODE, HTML, INPUT, NUMBERS, PASSWORD, PATH, QUERY, RANDOM, RECEIVER, REDIRECT,
    REGEX, SHELL, SQL, STRONG_RANDOM, SURE, URL, Call, Risk, Scope, Sink, Spec, Value,
    allows_origin, by_word, gets, is_query, split, words,
)
from leaktrail.detectors.code.language import Language
from leaktrail.detectors.code.lexer import NAME, STRING, Syntax, Token

_ON_THIS_SITE = INPUT & ~(URL | REDIRECT)  # always starts with a slash or this host


def _is_builder(call: Call) -> bool:
    """HttpRequest.newBuilder(uri) and new Request.Builder().url(address)."""
    return "Builder" in call.value.path or "WebClient" in call.value.path


def _is_directory(call: Call) -> bool:
    receiver = (call.value.text + call.value.path).lower()
    return any(word in receiver for word in ("ldap", "ctx", "context", "directory"))


def _is_xpath(call: Call) -> bool:
    return "xpath" in (call.value.text + call.value.path).lower()


_WEAK_CIPHER = re.compile(
    r"(?i)^(?:DES|DESede|RC2|RC4|ARCFOUR|Blowfish)\b|^AES$|^(?!RSA)\w{1,20}/ECB/")


def _has_weak_cipher(call: Call) -> bool:
    return bool(call.arguments and _WEAK_CIPHER.search(call.arguments[0].literal or ""))


def _skips_host_key(call: Call) -> bool:
    return [(argument.literal or "").lower() for argument in call.arguments] == [
        "stricthostkeychecking", "no"]


def _turns_off(call: Call) -> bool | None:
    return None if gets("false")(call) else False


_SINKS = by_word([
    *(Sink(f"*.{name}", SQL, "sql-injection", when=is_query)
      for name in words("executeQuery executeUpdate executeLargeUpdate execute addBatch "
                        "prepareStatement prepareCall createQuery createNativeQuery "
                        "createSQLQuery query queryForObject queryForList queryForMap "
                        "queryForRowSet update batchUpdate")),
    Sink("*.eval", CODE, "code-injection"),
    Sink("*.parseExpression", CODE, "code-injection"),
    Sink("Ognl.getValue", CODE, "code-injection"),
    Sink("MVEL.eval", CODE, "code-injection"),
    Sink("Runtime.getRuntime().exec", SHELL, "command-injection"),
    Sink("new ProcessBuilder", SHELL, "command-injection"),
    Sink("new ProcessBuilder", SHELL, "command-injection", ANY, when=Call.uses_shell),
    Sink("new ObjectInputStream", CODE, "unsafe-deserialization"),
    Sink("new XMLDecoder", CODE, "unsafe-deserialization"),
    Sink("new XStream().fromXML", CODE, "unsafe-deserialization"),
    Sink("new Yaml().load", CODE, "unsafe-deserialization"),
    *(Sink(f"new {name}", PATH, "path-traversal")
      for name in words("FileInputStream FileOutputStream FileReader FileWriter "
                        "RandomAccessFile FileSystemResource PrintWriter ZipFile")),
    *(Sink(f"new File().{name}", PATH, "path-traversal", RECEIVER)
      for name in words("delete mkdir mkdirs listFiles list createNewFile")),
    *(Sink(f"Files.{name}", PATH, "path-traversal")
      for name in words("readAllBytes readString readAllLines lines newInputStream "
                        "newOutputStream newBufferedReader newBufferedWriter write "
                        "writeString delete deleteIfExists copy move createDirectory "
                        "createDirectories createFile list walk")),
    *(Sink(f"Files.{name}", PATH, "path-traversal", 1) for name in words("copy move")),
    *(Sink(f"FileUtils.{name}", PATH, "path-traversal")
      for name in words("readFileToString readFileToByteArray writeStringToFile "
                        "deleteDirectory copyFile openInputStream")),
    Sink("*.transferTo", PATH, "path-traversal"),
    *(Sink(f"new URL().{name}", URL, "ssrf", RECEIVER)
      for name in words("openStream openConnection getContent")),
    *(Sink(f"*.{name}", URL, "ssrf")
      for name in words("getForObject getForEntity postForObject postForEntity exchange "
                        "postForLocation")),
    *(Sink(f"new {name}", URL, "ssrf")
      for name in words("HttpGet HttpPost HttpPut HttpDelete HttpPatch HttpHead")),
    Sink("HttpRequest.newBuilder", URL, "ssrf"),
    Sink("*.uri", URL, "ssrf", when=_is_builder),
    Sink("*.url", URL, "ssrf", when=_is_builder),
    Sink("Jsoup.connect", URL, "ssrf"),
    *(Sink(f"@response.{writer}.{name}", HTML, "xss")
      for writer in ("getWriter()", "getOutputStream()")
      for name in words("print println write append printf format")),
    Sink("@response.sendRedirect", REDIRECT, "open-redirect"),
    Sink("new RedirectView", REDIRECT, "open-redirect"),
    Sink("MessageDigest.getInstance().digest", PASSWORD, "weak-password-hash"),
    Sink("MessageDigest.getInstance().update", PASSWORD, "weak-password-hash"),
    *(Sink(f"DigestUtils.{name}", PASSWORD, "weak-password-hash")
      for name in words("md5Hex md5 sha1Hex sha1 sha256Hex sha256 sha512Hex sha512 "
                        "md5DigestAsHex")),
    Sink("Pattern.compile", REGEX, "regex-injection"),
    # With two arguments, this usually compares a password with its hash.
    Sink("*.matches", REGEX, "regex-injection", when=lambda call: len(call.arguments) == 1),
    *(Sink(f"*.{name}", REGEX, "regex-injection") for name in words("replaceAll replaceFirst")),
    Sink("*.search", QUERY, "ldap-injection", ANY, when=_is_directory),
    *(Sink(f"*.{name}", QUERY, "xpath-injection", when=_is_xpath)
      for name in words("evaluate compile selectNodes selectSingleNode")),
    Sink("*.lookup", CODE, "jndi-injection", when=_is_directory),
    Sink("Velocity.evaluate", CODE, "template-injection", ANY),
    Sink("new Template", CODE, "template-injection", ANY),
    *(Sink(f"@response.{name}", URL, "cors-any-site", 1, when=allows_origin)
      for name in words("setHeader addHeader")),
])

_RISKS = by_word([
    Risk("Cipher.getInstance", "weak-encryption", _has_weak_cipher),
    Risk("SSLContext.getInstance", "old-tls", gets("sslv3", "tlsv1", "tlsv1.1")),
    Risk("Algorithm.none", "jwt-not-verified"),
    Risk("*.parseClaimsJwt", "jwt-not-verified"),
    Risk("*.parseUnsecuredClaims", "jwt-not-verified"),
    *(Risk(f"*.{name}", "ssh-host-unchecked", _skips_host_key)
      for name in words("setConfig put setProperty")),
    *(Risk(f"*.{name}", "insecure-cookie", _turns_off) for name in words("setHttpOnly setSecure")),
    Risk("*csrf().disable", "csrf-disabled", lambda call: None),
    Risk("csrf.disable", "csrf-disabled", lambda call: None),
    Risk("*.csrf", "csrf-disabled", lambda call: None if any(
        "disable" in (argument.text + argument.returns)
        for argument in call.arguments) else False),
])
# What reads XML, and what in the file shows that outside entities are off.
_READS_XML = re.compile(
    r"(?:newDocumentBuilder\(\)\.parse|newSAXParser\(\)\.parse|new SAXBuilder\(\)\.build|"
    r"new SAXReader\(\)\.read|XMLInputFactory\.\w{1,30}\(\)\.createXML\w{1,20})$")
_SAFE_XML = re.compile(
    r"disallow-doctype-decl|external-general-entities|FEATURE_SECURE_PROCESSING|"
    r"ACCESS_EXTERNAL_DTD|SUPPORT_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES")

_SPEC = Spec(
    prefix="java",
    types={
        "HttpServletRequest": "@request", "ServletRequest": "@request",
        "WebRequest": "@request", "MultipartHttpServletRequest": "@request",
        "HttpServletResponse": "@response", "ServletResponse": "@response",
        "Random": "new Random()", "SecureRandom": "new SecureRandom()",
        "MessageDigest": "MessageDigest.getInstance()",
        "InitialContext": "new InitialContext()",
    },
    aliases={
        "this.request": "@request",
        "URI.create().toURL()": "new URL()", "new URI().toURL()": "new URL()",
        "Paths.get().toFile()": "new File()", "Path.of().toFile()": "new File()",
    },
    sources={
        **{f"@request.{name}()": INPUT for name in words(
            "getParameter getParameterValues getParameterMap getHeader getHeaders "
            "getQueryString getCookies getInputStream getReader getPart getParts "
            "getPathInfo getFile getFiles")},
        "@request.getRequestURI()": _ON_THIS_SITE & ~PATH,
        "@request.getRequestURL()": _ON_THIS_SITE & ~PATH,
    },
    sinks=_SINKS,
    risks=_RISKS,
    risky_names={
        "ALLOW_ALL_HOSTNAME_VERIFIER": "tls-check-disabled",
        "AllowAllHostnameVerifier": "tls-check-disabled",
        "NoopHostnameVerifier": "tls-check-disabled",
        "TrustAllStrategy": "tls-check-disabled",
        "InsecureTrustManagerFactory": "tls-check-disabled",
        "PromiscuousVerifier": "ssh-host-unchecked",
    },
    passing=words(
        "trim strip toLowerCase toUpperCase toString valueOf format formatted concat join "
        "split substring getBytes toCharArray get getOrDefault next readLine lines collect "
        "decode of asList orElse orElseGet orElseThrow ofNullable stream map filter "
        "findFirst toArray toList build resolve toPath toFile toURL toURI create intern "
        "repeat encodeToString digest encodeHexString fromString"
    ) | {
        f"new {name}" for name in (
            "String", "StringBuilder", "StringBuffer", "File", "URL", "URI",
            "InputStreamReader", "BufferedReader", "StringReader",
            "InputSource", "ByteArrayInputStream", "Scanner")
    },
    keeps_start=words("trim strip toString valueOf format formatted concat URL URI create "
                      "StringBuilder String append"),
    cleaning=words("replace replaceAll replaceFirst normalize toRealPath getCanonicalPath "
                   "getCanonicalFile cleanPath sanitize clean"),
    escaping={
        **dict.fromkeys(
            words("htmlEscape escapeHtml escapeHtml3 escapeHtml4 forHtml forHtmlContent "
                  "forHtmlAttribute escapeXml escapeXml10 escapeXml11 encodeForHTML"), HTML),
        "encode": HTML | URL | PATH | SQL | REDIRECT,
        "getFileName": PATH, "getName": PATH, "getBaseName": PATH, "getExtension": PATH,
        "escapeSql": SQL,
        **dict.fromkeys(words("filterEncode encodeForLDAP encodeForXPath encodeValue"), QUERY),
    },
    checking=words("matches equals equalsIgnoreCase contains containsKey startsWith endsWith "
                   "indexOf isDigits isNumeric isAlphanumeric find anyMatch noneMatch"),
    adding=words("append add put insert addAll"),
    random={
        "new Random()": RANDOM, "Math.random()": RANDOM, "RandomStringUtils.random": RANDOM,
        "ThreadLocalRandom.current()": RANDOM, "RandomStringUtils.secure": STRONG_RANDOM,
        "new SecureRandom()": STRONG_RANDOM, "SecureRandom.": STRONG_RANDOM,
        "UUID.randomUUID()": STRONG_RANDOM,
    },
)
_INPUT_ANNOTATIONS = words(
    "RequestParam PathVariable RequestBody RequestHeader CookieValue ModelAttribute "
    "RequestPart MatrixVariable QueryParam PathParam FormParam HeaderParam CookieParam "
    "BeanParam FormDataParam"
)
_ONE_PATH_PART = frozenset(("PathVariable", "PathParam"))  # cannot contain a slash
_MAPPING = re.compile(r"(?:Request|Get|Post|Put|Delete|Patch)Mapping$")


class _JavaReader(BraceReader):
    spec = _SPEC
    syntax = Syntax(triple_quotes=True, has_generics=True)
    lambda_symbol = "->"
    is_typed_first = True
    is_xml_safe = False

    def find(self, text: str) -> list[tuple[int, str, bool]]:
        self.is_xml_safe = _SAFE_XML.search(text) is not None
        return super().find(text)

    def statement(self, tokens: Sequence[Token], index: int) -> int:
        if tokens[index].is_name("import", "package"):
            return self._statement_end(tokens, index)
        return super().statement(tokens, index)

    def gets_input(self, before: Sequence[Token], scope: Scope) -> bool:
        for index, token in enumerate(before):
            if token.kind == NAME and _MAPPING.search(token.value):
                scope.returns_html = True
                options = before[index + 1].parts if index + 1 < len(before) else ()
                if any(
                    option.kind == STRING and "/json" in option.value
                    or "JSON" in option.value for option in options
                ):
                    scope.is_plain = True
        return False

    def function(
        self, before: Sequence[Token], parameters: Token, body: Sequence[Token]
    ) -> None:
        name = before[-1].value if before else ""
        if name == "checkServerTrusted" and not body or (
            name == "verify" and [token.value for token in body[:3]] == ["return", "true", ";"]
            and any(token.value == "SSLSession" for token in parameters.parts)
        ):
            self.report("tls-check-disabled", before[-1].start, SURE)
        super().function(before, parameters, body)

    def parameters(self, group: Token | None, scope: Scope, is_input: bool) -> None:
        for part in split(group.parts if group else (), ","):
            names = [token.value for token in part if token.kind == NAME]
            if not names:
                continue
            type_name = names[-2] if len(names) > 1 else ""
            flags = 0
            sources = _INPUT_ANNOTATIONS.intersection(names[:-1])
            if sources and type_name not in NUMBERS:
                flags = INPUT & ~PATH if sources & _ONE_PATH_PART else INPUT
                if any(":." in inner.value for token in part for inner in token.parts):
                    flags |= PATH
            path = self.spec.types.get(type_name, "")
            scope.values[names[-1]] = (flags, path, part[0].start)

    def fill(self, value: Value, group: Token) -> Value:
        if value.path.endswith("()"):  # a class without a name
            self.class_body((), group)
            return value
        return super().fill(value, group)

    def special(self, call: Call, start: int) -> Value | None:
        if call.value.word in (
            "setHostnameVerifier", "setDefaultHostnameVerifier", "hostnameVerifier",
            "setSSLHostnameVerifier",
        ) and any(argument.accepts for argument in call.arguments):
            self.report("tls-check-disabled", start, SURE)
        if not self.is_xml_safe and call.arguments and _READS_XML.search(call.value.path):
            self.check(CODE, "xxe", start, call.arguments[0].flags)
        if call.value.word == "quote" and call.value.path.endswith("Pattern.quote"):
            value = Value(call.arguments[0].flags & ~REGEX if call.arguments else 0)
            return value
        return None


def _check(text: str, path: str) -> list[tuple[int, str, bool]]:
    return _JavaReader(path).find(text)


JAVA = Language(name="Java", suffixes=(".java",), rules_file="java.toml", check=_check)
