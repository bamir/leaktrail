"""Every language except PHP: examples that should match, and similar ones that should not."""

import time

import examples_csharp
import examples_go
import examples_java
import examples_javascript
import examples_python
import pytest

from leaktrail.detectors.code import LANGUAGES
from leaktrail.detectors.languages import language_of
from leaktrail.detectors.code.csharp import CSHARP
from leaktrail.detectors.code.go import GO
from leaktrail.detectors.code.java import JAVA
from leaktrail.detectors.code.javascript import JAVASCRIPT
from leaktrail.detectors.code.language import TooDeep
from leaktrail.detectors.code.python import PYTHON

EXAMPLES = {
    "py": (PYTHON, examples_python),
    "js": (JAVASCRIPT, examples_javascript),
    "java": (JAVA, examples_java),
    "cs": (CSHARP, examples_csharp),
    "go": (GO, examples_go),
}
ALL = [language for language, _ in EXAMPLES.values()]


@pytest.mark.parametrize("prefix, rule, code", [
    (prefix, rule, code)
    for prefix, (_, examples) in EXAMPLES.items()
    for rule, codes in examples.RISKY.items()
    for code in codes
])
def test_risky_code_is_found(prefix, rule, code):
    problems = EXAMPLES[prefix][0].find(code)
    assert {problem.rule.id for problem in problems} == {f"{prefix}-{rule}"}


@pytest.mark.parametrize("prefix, code", [
    (prefix, code) for prefix, (_, examples) in EXAMPLES.items() for code in examples.SAFE
])
def test_similar_safe_code_is_not(prefix, code):
    assert EXAMPLES[prefix][0].find(code) == []


@pytest.mark.parametrize("prefix", EXAMPLES)
def test_every_rule_has_an_example(prefix):
    language, examples = EXAMPLES[prefix]
    assert {f"{prefix}-{rule}" for rule in examples.RISKY} == set(language.rules())
    for rule in language.rules().values():
        assert rule.fix and rule.description and rule.name


@pytest.mark.parametrize("path, name", [
    ("a.php", "PHP"), ("a.py", "Python"), ("A.PY", "Python"), ("a.js", "JavaScript"),
    ("src/App.tsx", "JavaScript"), ("a.mjs", "JavaScript"), ("a.java", "Java"),
    ("a.cs", "C#"), ("a.go", "Go"), ("a.min.js", None), ("a.d.ts", None),
    ("a.pb.go", None), ("a.designer.cs", None), ("a.css", None), ("py", None),
    ("a.js.map", None), ("a.json", None),
    ("b/Dockerfile", "Dockerfile"), ("docker-compose.dev.yml", "Docker Compose"),
    (".github/workflows/a.yml", "GitHub Actions"), ("k/a.yaml", "Kubernetes"),
])
def test_languages_are_recognized(path, name):
    language = language_of(path)
    assert (language.name if language else None) == name


def test_rule_ids_are_unique():
    rule_ids = [rule_id for language in LANGUAGES for rule_id in language.rules()]
    assert len(rule_ids) == len(set(rule_ids))


CHECKS = [
    (PYTHON, "if p not in ALLOWED:\n    raise ValueError\n", "p = request.args['p']\n",
     "open(p)\n"),
    (PYTHON, "if not is_valid(p):\n    raise ValueError\n", "p = request.args['p']\n",
     "open(p)\n"),
    (JAVASCRIPT, "if (!ALLOWED.includes(u)) return;\n", "const u = req.query.u;\n",
     "fetch(u);\n"),
    (JAVASCRIPT, "if (!/^[a-z]+$/.test(u)) return;\n", "const u = req.query.u;\n",
     "fetch(u);\n"),
    (JAVA, 'if (!u.matches("[a-z]+")) return;\n', 'String u = request.getParameter("u");\n',
     "new HttpGet(u);\n"),
    (CSHARP, "if (!allowed.Contains(u)) return;\n", 'var u = Request.Query["u"];\n',
     "Response.Redirect(u);\n"),
    (GO, "if !allowed.MatchString(u) {\n\treturn\n}\n", 'u := r.FormValue("u")\n',
     "http.Get(u)\n"),
]


@pytest.mark.parametrize("language, check, source, use", CHECKS)
def test_a_value_that_was_checked_is_less_certain(language, check, source, use):
    start, end = "", ""
    if language is JAVA:
        start, end = "class A { void a(HttpServletRequest request) {\n", "}}"
    elif language is GO:
        start, end = "func a(w http.ResponseWriter, r *http.Request) {\n", "}"
    [problem] = language.find(start + source + use + end)
    assert problem.confidence == "high"
    [problem] = language.find(start + source + check + use + end)
    assert problem.confidence == "low"


JAVA_START = "class A { void a(HttpServletRequest r) { "


@pytest.mark.parametrize("language, code", [
    (PYTHON, "a = request.args['a']\nif not a: a = 'x'\neval(a)\n"),
    (PYTHON, "a = request.args['a']\nif b: c = 1; a = 'x'\neval(a)\n"),
    (PYTHON, "if b:\n    a = request.args['a']\nelse: a = 'x'\neval(a)\n"),
    (JAVASCRIPT, "let a = req.query.a; if (!a) a = 'x'; eval(a)"),
    (JAVASCRIPT, "let a = req.query.a\nif (!a) a = 'x'\neval(a)"),
    (JAVASCRIPT, "let a = ''; if (b) a = req.query.a; else a = 'x'; eval(a)"),
    (JAVASCRIPT, "let a = req.query.a; if (b) for (const c of d) a = c; eval(a)"),
    (JAVA, JAVA_START + 'String a = r.getParameter("a"); if (a == null) a = ""; '
     "new HttpGet(a); }}"),
    (CSHARP, 'var a = Request.Query["a"]; if (a == null) a = ""; Response.Redirect(a);'),
])
def test_a_value_replaced_only_sometimes_is_still_followed(language, code):
    assert len(language.find(code)) == 1


@pytest.mark.parametrize("language, code", [
    (PYTHON, "a = request.args['a']\nif b: c = 1\na = 'x'\neval(a)\n"),
    (JAVASCRIPT, "let a = req.query.a; if (b) c = 1; a = 'x'; run(a); fetch(a)"),
    (JAVA, JAVA_START + 'String a = r.getParameter("a"); if (b) c = 1; a = "x"; '
     "new HttpGet(a); }}"),
    (CSHARP, 'var a = Request.Query["a"]; if (b) c = 1; a = "x"; Response.Redirect(a);'),
])
def test_a_value_that_is_always_replaced_is_not_followed(language, code):
    assert not [p for p in language.find(code) if p.confidence == "high"]


def test_quotes_at_the_edge_of_a_csharp_string():
    code = 'var q = @"SELECT * FROM a WHERE b=""" + {} + @""""; db.Execute(q);'
    assert len(CSHARP.find(code.replace("{}", 'Request.Query["b"]'))) == 1
    assert not CSHARP.find(code.replace("{}", "b"))


@pytest.mark.parametrize("parameter, count", [
    ("@Query('a') a: string", 1), ("@Body() a: Data", 1), ("@Param('a') a", 1),
    ("@Query('a') a: number", 0), ("@Param('a', ParseIntPipe) a: Id", 0),
    ("@Inject('a') a: string", 0),
])
def test_nestjs_parameters(parameter, count):
    code = f"class A {{ @Get() f({parameter}) {{ return fetch(a) }} }}"
    assert len(JAVASCRIPT.find(code, "a.ts")) == count


@pytest.mark.parametrize("language", ALL, ids=lambda language: language.name)
@pytest.mark.parametrize("code", [
    "'", '"', "`", '"""', "'''", 'f"{a', '$"{a', "`${a", "/*", "//", "#", "/", "}", ")", "]",
    "\\", "f(", "[", "{", "<a", "<a b={", "</a>", "<>", "function", "function (", "def",
    "def f(", "class", "class A", "func", "func (", "func (a) b", "a =", "=", "=>", "->", ".",
    "a.", "?.", "new", "new A", "import", "import {", "from a import", "for", "for (", "for a in",
    "for (a of", "if", "if (", "case", "case a", "case a:", "@", "@a(", "return", "a ? b",
    "a ? b :", "lambda", "lambda:", "x if", "else", "var", "const (", "var {", "map[", "[]",
    "type", "try", "using", "using (", "delegate", "a <", "a<b", "a!", "...", "async", "switch",
    "default", "export default", "\r\n", "\t", "\0", "é", "a:", ":", "select", "struct {",
])
def test_broken_code_does_not_stop_the_scan(language, code):
    for text in (code, f"{code}\n{code}", f"x({code})", f"{code} a.b(c)\n", f"a = {code}"):
        language.find(text)


HOSTILE = [
    "(", "[", "{", "a(", "a[", "{}", "()", "a=", "a=>", "a->", "a.", "a,", "a+", "a ? ", "a:",
    '"', "'", "`", '"""', 'f"{', '$"{', "`${", "'\\", "/*", "//", "#", "/", "/[", "/[a]", "=/[/]",
    "<a ", "<a>", "<a b={", "<a>{", "</a>", "a<", "a<b,", "a<b>", "new ", "new a(", "\n", " ", "\t",
    "\n ", "a\n", "\\", "\\\n", "a:\n", "if a:\n", "if a: ", "if a: b\n", "function(){", "func(){", "lambda:", "lambda a:",
    "class a{", "def f():\n", "for a in b ", "for(a of b)", "if(a)", "else ", "case a:", "import a,",
    "from a import b,", "@a\n", "a b ", "!", "-", "...", "0", "0.", "$", "_", "é", "a.b(c).",
    "x+=request.args;", "a=req.query;{a=1}", "f'{a:", "f'{a:{", "a in ", "a if b else ", "async ",
    "{a:", "[a for a in ", "(a)", "(a)=>", "a`", "a!", "using ", "delegate{", "var a,", "$$\"\"\"{{",
    "map[a]", "func a(b ", "*a", "case ", "return ", "await ", "a?.", "\"\"\"\"", "}", ")]}",
]


@pytest.mark.parametrize("language", ALL, ids=lambda language: language.name)
def test_crafted_files_cannot_make_the_checks_hang(language):
    for piece in HOSTILE:
        text = piece * (10_000 // len(piece))
        start = time.perf_counter()
        try:
            language.find(text)
        except TooDeep:
            pass
        assert time.perf_counter() - start < 3, repr(piece)


@pytest.mark.parametrize("path, count", [
    ("shop/settings.py", 1), ("shop/settings/base.py", 1), ("settings_production.py", 1),
    ("shop/settings/dev.py", 0), ("shop/settings/local.py", 0), ("shop/models.py", 0),
])
def test_debug_mode_in_django_settings(path, count):
    assert [p.rule.id for p in PYTHON.find("DEBUG = True\n", path)] == ["py-debug-mode"] * count
    assert PYTHON.find("DEBUG = env('DEBUG')\n", path) == []


def test_deep_nesting_that_is_not_hostile_is_checked():
    code = "a(() => {" * 25 + "eval(req.query.a)" + "})" * 25
    assert len(JAVASCRIPT.find(code)) == 1
    indented = "".join("  " * n + "if a:\n" for n in range(40)) + "  " * 40 + "eval(request.data)"
    assert len(PYTHON.find(indented)) == 1


def test_line_numbers():
    code = "x = '''\n\n'''\ny = (1,\n  eval(request.args['a']))\n# \neval(request.data)\n"
    assert [problem.line for problem in PYTHON.find(code)] == [5, 7]
    code = "const a = `\n${eval(req.query.a)}\n`;\r\n/*\n*/ eval(req.body)"
    assert [problem.line for problem in JAVASCRIPT.find(code)] == [2, 5]
