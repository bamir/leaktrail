"""Findings that are only in tests or documentation rank lower, but are never hidden."""

import json

import fakes
import pytest

from leaktrail import staged
from leaktrail.cli import main
from leaktrail.detectors.places import is_test_or_docs
from leaktrail.detectors.rules import RuleError, parse_rules
from leaktrail.reports import html, terminal
from leaktrail.scanner import scan
from sample_repo import SampleRepo
from test_html import Page

PASSWORD = f'password = "{fakes.chars(fakes.ALPHANUMERIC, 14)}"\n'
ADDRESS = f"postgres://app:{fakes.chars(fakes.ALPHANUMERIC, 14)}@db.internal/app\n"
TOKEN = "ghp_" + fakes.chars(fakes.ALPHANUMERIC, 36) + "\n"
RISKY = "<?php\n$rows = mysqli_query($db, \"SELECT * FROM t WHERE a = '$_GET[a]'\");\n"


@pytest.fixture
def repo(tmp_path):
    return SampleRepo(tmp_path / "repo")


def severities(repo):
    return [finding.severity for finding in scan(repo.path).findings]


@pytest.mark.parametrize("path", [
    "tests/a.py", "src/test/java/A.java", "app/__tests__/a.js", "pkg/testdata/key.txt",
    "Shop.Tests/Login.cs", "ShopTests/Login.cs", "unit-tests/a.rb", "Docs/setup.txt",
    "examples/app/config.yml", "test_api.py", "pkg/api_test.go", "src/api.spec.ts",
    "src/api.test.js", "src/ShopTest.java", "conftest.py", "README", "guide/setup.md",
    ".env.example",
])
def test_tests_and_documentation_are_recognized(path):
    assert is_test_or_docs(path)


@pytest.mark.parametrize("path", [
    "", "src/a.py", "contest/a.py", "latest/a.py", "src/Contest.java", "attestation.go",
    "src/testimonials.php", "protest.js", "inspect/a.go", "doctor/a.py", "document.py",
    "sampler/a.py", "src/readme_parser.py", ".env", "config/test.yml", "greatest.js",
])
def test_ordinary_files_are_not(path):
    assert not is_test_or_docs(path)


@pytest.mark.parametrize("text, ordinary, lower", [
    (PASSWORD, "medium", "low"), (ADDRESS, "high", "low"),
    (fakes.pem(), "critical", "medium"), (fakes.jwt_parts(), "medium", "low"),
    (TOKEN, "critical", "critical"),  # a real one works wherever it is
])
def test_severity_depends_on_the_place(repo, text, ordinary, lower):
    repo.write("tests/a.py", text)
    repo.commit("Add")
    [finding] = scan(repo.path).findings
    assert (finding.severity, finding.in_tests) == (lower, True)
    repo.write("src/a.py", text)
    repo.commit("Use it")
    [finding] = scan(repo.path).findings
    assert (finding.severity, finding.in_tests) == (ordinary, False)
    # It was in ordinary code once, so it still counts in full.
    repo.git("rm", "-q", "src/a.py")
    repo.commit("Remove it")
    assert severities(repo) == [ordinary]


def test_a_message_counts_as_an_ordinary_place(repo):
    repo.write("tests/a.py", ADDRESS)
    repo.commit(f"Use {ADDRESS}")
    assert severities(repo) == ["high"]


def test_ordinary_places_come_first(repo):
    other = "ghp_" + fakes.chars(fakes.ALPHANUMERIC, 36, "other")
    repo.write("docs/a.txt", TOKEN)
    repo.write("src/z.py", other)
    repo.commit("Add")
    paths = [finding.locations[0].path for finding in scan(repo.path).findings]
    assert paths == ["src/z.py", "docs/a.txt"]


def test_risky_code_goes_down_one_level(repo):
    repo.write("src/a.php", RISKY)
    repo.write("tests/a.php", RISKY)
    repo.commit("Add")
    found = [(f.path, f.severity, f.in_tests) for f in scan(repo.path).code_findings]
    assert found == [("src/a.php", "critical", False), ("tests/a.php", "high", True)]


def test_fail_on_uses_the_lower_severity(repo):
    repo.write("tests/a.py", ADDRESS)
    repo.commit("Add")
    assert main(["scan", str(repo.path), "--fail-on", "high"]) == 0
    assert main(["scan", str(repo.path), "--fail-on", "low"]) == 1


def test_a_staged_test_password_is_ranked_lower_but_still_found(repo):
    repo.write("tests/a.py", ADDRESS)
    repo.git("add", "-A")
    assert [f.severity for f in staged.check(repo.path).findings] == ["low"]


def test_reports_say_why(repo, capsys):
    repo.write("tests/a.py", PASSWORD)
    repo.write("tests/a.php", RISKY)
    repo.commit("Add")
    result = scan(repo.path)
    text = terminal.render(result)
    assert "  only found in tests, documentation or examples\n" in text
    assert "  this file is in tests, documentation or examples\n" in text
    content = Page(html.render(result))
    assert all("in tests, documentation or examples" in card for card in content.cards)
    assert [a["data-files"] for a in content.all("article")] == ["tests", "tests"]
    assert ("files", "tests") in {(i.get("name"), i.get("value")) for i in content.all("input")}
    assert main(["scan", str(repo.path), "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["findings"][0]["in_tests"] and report["code_findings"][0]["in_tests"]


def test_a_wrong_severity_in_a_rule_is_refused():
    rule = """[[rules]]
id = "a"
name = "A"
pattern = '(a)'
keywords = ["a"]
severity = "high"
severity_in_tests = "tiny"
confidence = "high"
fix = ["Fix it."]
"""
    with pytest.raises(RuleError):
        parse_rules(rule)
    assert parse_rules(rule.replace("tiny", "low"))[0].severity_in_tests == "low"
