"""Risky code from the scan of a repository to the reports."""

import json
import os

import fakes
import pytest

from leaktrail.cli import main
from leaktrail.detectors.php import PHP
from leaktrail.detectors.rules import load_rules
from leaktrail.findings import CodeFinding, Origin
from leaktrail.history import HistoryError, Repository
from leaktrail.reports import html, terminal
from leaktrail.reports import json as json_report
from leaktrail.scanner import ScanResult, scan
from sample_repo import SampleRepo
from test_context import commit
from test_html import ATTACK, Page, finding

RISKY = "<?php\necho $_GET['a'];\n"


@pytest.fixture
def repo(tmp_path):
    return SampleRepo(tmp_path / "repo")


def places(result):
    return [(f.path, f.line, f.rule_id) for f in result.code_findings]


def test_only_current_php_files_are_checked(repo):
    repo.write("old.php", RISKY)
    repo.write("fixed.php", RISKY)
    commit(repo, "Add")
    repo.git("rm", "-q", "old.php")
    repo.write("fixed.php", "<?php\necho 1;\n")
    repo.write("notes.txt", RISKY)
    repo.write("src/a.php", RISKY)
    repo.write("src/copy.php", RISKY)
    commit(repo, "Change")
    repo.write("uncommitted.php", RISKY)
    result = scan(repo.path)
    assert places(result) == [("src/a.php", 2, "php-xss"), ("src/copy.php", 2, "php-xss")]
    assert result.code_files == 3 and result.code_complete
    assert result.findings == []


def test_every_language_is_checked(repo):
    repo.write("a.php", RISKY)
    repo.write("a.py", "eval(request.args['a'])\n")
    repo.write("a.jsx", "const a = eval(req.query.a)\n")
    repo.write("a.java", "class A { void a(HttpServletRequest r) {\n"
                         "new HttpGet(r.getParameter(\"a\")); } }\n")
    repo.write("a.cs", "class A { void B() {\nResponse.Redirect(Request.Query[\"a\"]); } }\n")
    repo.write("a.go", "func a(r *http.Request) {\nhttp.Get(r.FormValue(\"a\"))\n}\n")
    # The same content under a name of another language is read as that language.
    repo.write("copy.go", "eval(request.args['a'])\n")
    commit(repo, "Add", "Ana")
    result = scan(repo.path)
    assert sorted(places(result)) == [
        ("a.cs", 2, "cs-open-redirect"), ("a.go", 2, "go-ssrf"),
        ("a.java", 2, "java-ssrf"), ("a.jsx", 1, "js-code-injection"),
        ("a.php", 2, "php-xss"), ("a.py", 1, "py-code-injection"),
    ]
    assert result.code_files == 7 and result.code_complete
    assert all(f.last_changed.author == "Ana" for f in result.code_findings)


def test_shows_who_last_changed_the_line(repo):
    repo.write("a.php", RISKY)
    first = commit(repo, "Add", "Ana")
    # Neither other lines nor spaces count as a change.
    repo.write("a.php", "<?php\n// More\nif ($b) {\n    echo $_GET['a'];\n}\n")
    commit(repo, "Indent", "Ben", day=2)
    [found] = scan(repo.path).code_findings
    assert found.line == 4
    assert found.last_changed == Origin(
        first, "Ana", "ana@example.com", "2026-01-01T10:00:00+05:30"
    )
    # Someone else's line now has the number that Ana's line had at first.
    repo.write("a.php", "<?php\necho $_GET['b'];\nif ($b) {\n    echo $_GET['a'];\n}\n")
    commit(repo, "Add above", "Eve", day=2)
    found = scan(repo.path).code_findings
    assert [(f.line, f.last_changed.author) for f in found] == [(2, "Eve"), (4, "Ana")]
    repo.write("a.php", "<?php\necho $_GET['b'] . 1;\n")
    second = commit(repo, "Change", "Ben", day=3)
    [found] = scan(repo.path).code_findings
    assert (found.last_changed.commit, found.last_changed.author) == (second, "Ben")


def test_scan_from_a_subfolder_and_many_lines(repo):
    repo.write("sub/deep/x.txt", "x")
    repo.write("top é.php", "<?php\n" + "echo $_GET['a'];\n" * 60)
    commit(repo, "Add", "Ana")
    result = scan(repo.path / "sub" / "deep")
    assert len(result.code_findings) == 60
    assert all(f.last_changed.author == "Ana" for f in result.code_findings)
    assert result.context_complete


def test_shallow_clone_does_not_blame_anyone(repo, tmp_path):
    repo.write("a.php", RISKY)
    commit(repo, "Add", "Ana")
    repo.write("b.txt", "b")
    commit(repo, "More", "Ben", day=2)
    clone = tmp_path / "clone"
    repo.git("clone", "-q", "--depth", "1", repo.path.as_uri(), str(clone))
    result = scan(clone)
    [found] = result.code_findings
    assert found.last_changed.author is None and not found.last_changed.exact
    assert "line last changed in or before commit" in terminal.render(result)


def test_findings_are_kept_when_git_cannot_tell_who_changed_them(repo, monkeypatch):
    def fail(*_):
        raise HistoryError("broken")

    repo.write("a.php", RISKY)
    commit(repo, "Add")
    monkeypatch.setattr(Repository, "last_changes", fail)
    result = scan(repo.path)
    assert result.code_findings[0].last_changed is None
    assert not result.context_complete
    assert "line last changed by: unknown" in terminal.render(result)


def test_files_that_cannot_be_checked_are_reported(repo):
    repo.write("deep.php", "<?php " + "[" * 5000)
    repo.write("binary.php", b"<?php \0")
    repo.write("good.php", RISKY)
    commit(repo, "Add")
    result = scan(repo.path)
    assert places(result) == [("good.php", 2, "php-xss")]
    assert result.code_files == 1 and not result.code_complete
    assert "some current files could not be checked" in terminal.render(result)


def test_repository_settings_cannot_run_programs_or_hide_a_change(repo, tmp_path):
    marker = tmp_path / "ran"
    repo.write("a.php", "<?php\n")
    commit(repo, "Start", "Zoe")
    repo.write("a.php", RISKY)
    repo.write(".gitattributes", "*.php diff=evil filter=evil\n")
    added = commit(repo, "Add", "Ana", day=2)
    repo.write("ignored", added + "\n")
    program = f"echo ran > '{marker.as_posix()}'; cat"
    for name in ("diff.evil.textconv", "diff.evil.command", "filter.evil.smudge",
                 "filter.evil.clean", "core.pager", "pager.blame", "core.fsmonitor"):
        repo.git("config", name, program)
    repo.git("config", "blame.ignoreRevsFile", str(repo.path / "ignored"))
    [found] = scan(repo.path).code_findings
    assert found.last_changed.author == "Ana"
    assert not marker.exists()


@pytest.mark.skipif(os.name == "nt", reason="Windows does not allow these names")
def test_unusual_file_names(repo):
    for name in ("-L1.php", "a\nb.php", ":(top)x.php"):
        repo.write(name, RISKY)
    commit(repo, "Add", "Ana")
    found = scan(repo.path).code_findings
    assert len(found) == 3 and all(f.last_changed.author == "Ana" for f in found)


@pytest.mark.parametrize("output_format", ["text", "json", "html"])
def test_reports_describe_the_problem_without_showing_the_code(
    repo, capsys, output_format
):
    secret = "ghp_" + fakes.chars(fakes.ALPHANUMERIC, 36)
    repo.write(f"{secret}.php", f"<?php\nmysqli_query($c, 'SELECT {secret}' . $_GET['a']);")
    commit(repo, "Add", "Ana")
    assert main(["scan", str(repo.path), "--format", output_format]) == 0
    output = capsys.readouterr().out
    assert secret not in output
    rule = PHP.rules()["php-sql-injection"]
    for part in (rule.name, rule.description, "Ana", ".php"):
        assert part in output


def code_finding(rule_id="php-xss", path="a.php", author="Ana", confidence="high"):
    rule = PHP.rules()[rule_id]
    return CodeFinding(
        rule_id=rule.id, name=rule.name, severity=rule.severity, confidence=confidence,
        path=path, line=3, object_id="b" * 40,
        last_changed=Origin("c" * 40, author, "ana@example.com", "2026-01-02T10:00:00"),
        description=rule.description, fix=rule.fix,
    )


def test_json_fields():
    report = json.loads(json_report.render(ScanResult(code_findings=[code_finding()])))
    assert report["format_version"] == 1 and report["findings"] == []
    assert set(report["code_findings"][0]) == {
        "rule_id", "name", "severity", "confidence", "path", "line", "object_id",
        "last_changed", "description", "fix", "in_tests", "cwe", "owasp",
    }


@pytest.mark.parametrize("rule_id", PHP.rules())
def test_html_shows_every_rule_with_its_steps(rule_id):
    content = Page(html.render(ScanResult(code_findings=[code_finding(rule_id)])))
    rule = PHP.rules()[rule_id]
    for part in (rule.name, rule.description, *rule.fix):
        assert part in content.cards[0]
    # Nothing was leaked, so there is no history to clean.
    assert "clean the history" not in content.text
    assert "No secrets were found" in content.text


def test_text_from_the_repository_cannot_add_html_or_control_the_terminal():
    attack = code_finding(path=ATTACK, author=ATTACK)
    expected = Page(html.render(ScanResult(code_findings=[code_finding()])))
    attacked = Page(html.render(ScanResult(code_findings=[attack])))
    assert [tag for tag, _ in attacked.tags] == [tag for tag, _ in expected.tags]
    shown = terminal.render(ScanResult(code_findings=[attack]))
    assert "\x1b" not in shown and "\u202e" not in shown


def test_html_links_to_the_most_urgent_findings():
    many = [code_finding("php-debug-mode"), code_finding("php-sql-injection", confidence="low")]
    many += [code_finding()] * 5
    few = Page(html.render(ScanResult(code_findings=many[:5])))
    assert "Fix these first" not in few.text
    many += [code_finding("php-sql-injection", path=ATTACK)]
    known = next(rule for rule in load_rules() if rule.severity == "critical")
    content = Page(html.render(ScanResult([finding(known)], code_findings=many)))
    links = [link["href"] for link in content.all("a") if link["href"].startswith("#")]
    # Critical before high, and nothing that is doubtful or less serious.
    assert links[:5] == ["#finding-1", "#code-8", "#code-3", "#code-4", "#code-5"]
    assert "After these, 2 more are critical or high." in content.text
    ids = {attributes["id"] for _, attributes in content.tags if "id" in attributes}
    assert {link[1:] for link in links} <= ids


def test_reports_name_the_kind_of_weakness(repo, capsys):
    repo.write("a.php", RISKY)
    repo.write("b.js", "new RegExp(req.query.a)")
    commit(repo, "Add")
    for output_format in ("text", "html"):
        assert main(["scan", str(repo.path), "--format", output_format]) == 0
        output = capsys.readouterr().out
        assert "CWE-79, OWASP A05:2025 Injection" in output and "CWE-1333" in output


def test_html_filters_cover_secrets_and_code():
    result = ScanResult([finding()], code_findings=[code_finding(confidence="low")])
    content = Page(html.render(result))
    kinds = [article["data-kind"] for article in content.all("article")]
    assert kinds == ["secret", "code"]
    offered = {(i["name"], i["value"]) for i in content.all("input") if "name" in i}
    assert {("kind", "secret"), ("kind", "code"), ("severity", "high")} <= offered
    ids = [attributes["id"] for _, attributes in content.tags if "id" in attributes]
    assert len(ids) == len(set(ids))
    assert "false alarm" in content.cards[1]
