import base64
import hashlib
import os
import re
from dataclasses import replace
from html.parser import HTMLParser

import fakes
import pytest

from leaktrail.cli import main
from leaktrail.detectors import MASK, generic
from leaktrail.detectors.rules import load_rules
from leaktrail.findings import Finding, Location, Origin
from leaktrail.history import ReadStats
from leaktrail.reports import html
from leaktrail.scanner import ScanResult
from sample_repo import SampleRepo

SECRET = "ghp_" + fakes.chars(fakes.ALPHANUMERIC, 36)
ATTACK = "\"'><script>alert(1)</script><img src=x onerror=alert(1)>&amp;\x1b\u202e"


class Page(HTMLParser):
    """Collect the tags, and the text of each finding."""

    def __init__(self, text):
        super().__init__()
        self.tags, self.cards, self.inside, self.text = [], [], False, ""
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if tag == "article":
            self.inside = True
            self.cards.append("")

    def handle_endtag(self, tag):
        if tag == "article":
            self.inside = False

    def handle_data(self, data):
        self.text += data
        if self.inside:
            self.cards[-1] += data

    def all(self, tag):
        return [attributes for name, attributes in self.tags if name == tag]


def finding(rule=generic.RULE, path="a.py", present=True, author="Ana", places=1):
    return Finding(
        rule_id=rule.id, name=rule.name, severity=rule.severity,
        confidence=rule.confidence, masked=MASK, still_present=present,
        introduced=Origin("c" * 40, author, "ana@example.com", "2026-01-02T10:00:00"),
        locations=tuple(
            Location("file", "b" * 40, f"{path}{n or ''}", 3, "c" * 40, present)
            for n in range(places)
        ),
        fix=rule.fix,
    )


def page(*findings, **options):
    return Page(html.render(ScanResult(list(findings), **options)))


def test_text_from_the_repository_cannot_add_html():
    expected = page(finding())
    attacked = page(finding(path=ATTACK, author=ATTACK))
    assert [tag for tag, _ in attacked.tags] == [tag for tag, _ in expected.tags]
    assert "<script>alert(1)</script>" in attacked.cards[0]  # shown as text
    assert "&amp;\\x1b\\u202e" in attacked.cards[0]


def test_a_path_never_becomes_part_of_a_command():
    raw = html.render(ScanResult([finding(path="$(touch x)")]))
    commands = re.findall(r"<pre>(.*?)</pre>", raw, re.DOTALL)
    assert "git show " + "b" * 40 in commands
    assert not any("touch" in command for command in commands)
    # Nor is the reader told to put one there.
    assert not any(re.search(r"--path[ =]|path/to", command) for command in commands)
    assert any("--paths-from-file ../paths.txt" in command for command in commands)
    assert "Do not paste a path from the report into a command" in raw


def test_page_loads_nothing_and_only_runs_its_own_script():
    raw = html.render(ScanResult([finding()]))
    content = Page(raw)
    assert not any(
        name in attributes for _, attributes in content.tags
        for name in ("src", "srcset", "style", "onclick", "action")
    )
    assert not content.all("link") and "@import" not in raw and "url(" not in raw
    policy = next(
        m["content"] for m in content.all("meta")
        if m.get("http-equiv") == "Content-Security-Policy"
    )
    assert "default-src 'none'" in policy and "unsafe" not in policy
    for tag in ("style", "script"):
        [body] = re.findall(rf"<{tag}>(.*?)</{tag}>", raw, re.DOTALL)
        digest = base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()
        assert f"{tag}-src 'sha256-{digest}'" in policy


def test_page_is_ascii_and_keeps_other_characters():
    raw = html.render(ScanResult([finding(author="Jürgen 李")]))
    assert raw.isascii()
    assert "Jürgen 李" in Page(raw).cards[0]


@pytest.mark.parametrize("rule", [*load_rules(), *generic.RULES], ids=lambda r: r.id)
def test_every_secret_type_has_steps_in_the_right_order(rule):
    [card] = page(finding(rule)).cards
    steps = [card.index(step) for step in rule.fix]
    revoke = card.index("Make the leaked secret useless")
    code = card.index("Take it out of the current code")
    clean = card.index("Clean the history")
    assert revoke < min(steps) and max(steps) < code < clean
    assert ("false alarm" in card) == (rule.confidence == "low")


@pytest.mark.parametrize("present, in_code", [(True, True), (None, True), (False, False)])
def test_steps_depend_on_whether_the_secret_is_in_the_code(present, in_code):
    [card] = page(finding(present=present)).cards
    assert ("Take it out of the current code" in card) == in_code
    assert ("Check the current code" in card) == (not in_code)


def test_filters_match_the_findings():
    rules = {rule.id: rule for rule in load_rules()}
    content = page(finding(rules["npm-token"]), finding(present=False),
                   finding(present=None))
    cards = [
        (a["data-severity"], a["data-status"], a["data-files"], a["data-confidence"])
        for a in content.all("article")
    ]
    assert cards == [("critical", "current", "ordinary", "high"),
                     ("medium", "history", "ordinary", "low"),
                     ("medium", "unknown", "ordinary", "low")]
    offered = {(i["name"], i["value"]) for i in content.all("input") if "name" in i}
    names = ("severity", "status", "files", "confidence")
    assert offered == {pair for card in cards for pair in zip(names, card)} | {
        ("kind", "secret")
    }
    # Without JavaScript the filters stay hidden and every finding is visible.
    assert "hidden" in content.all("form")[0]
    assert not any("hidden" in a for a in content.all("article"))


def test_search_covers_the_type_author_and_places():
    raw = html.render(ScanResult([finding(path="deploy.sh")]))
    parts = re.findall(r"<(\w+) data-search>(.*?)</\1>", raw, re.DOTALL)
    searched = " ".join(text for _, text in parts)
    for word in (generic.RULE.name, "Ana", "deploy.sh"):
        assert word in searched
    assert generic.RULE.fix[0] not in searched


def test_links_inside_the_page_lead_somewhere():
    content = page(finding())
    ids = {attributes.get("id") for _, attributes in content.tags}
    targets = {a["href"][1:] for a in content.all("a") if a["href"].startswith("#")}
    assert targets and targets <= ids


def test_long_lists_of_places_are_shortened():
    [card] = page(finding(present=False, places=23)).cards
    assert "and 3 more places in the history" in card


@pytest.mark.parametrize("present", [True, None])
def test_every_place_that_may_need_an_edit_is_listed(present):
    [card] = page(finding(present=present, places=23)).cards
    assert "a.py22:3" in card and "more places" not in card


def test_a_mixed_list_only_hides_old_places():
    current, old = finding(places=22), finding(present=False, path="old", places=5)
    mixed = replace(current, locations=current.locations + old.locations)
    [card] = page(mixed).cards
    assert "a.py21:3" in card and "old:3" not in card
    assert "and 5 more places in the history" in card


def test_empty_result_does_not_promise_safety():
    content = page()
    assert "No secrets were found" in content.text and "can miss some" in content.text
    assert not content.all("form") and "clean the history" not in content.text


def test_warnings_are_shown():
    text = page(stats=ReadStats(missing=2), is_shallow=True, context_complete=False).text
    for part in ("2 objects are missing", "shallow clone", "could not read part"):
        assert part in text


@pytest.fixture
def repo(tmp_path):
    repo = SampleRepo(tmp_path / "repo")
    repo.write("a.txt", SECRET)
    repo.commit("Add")
    return repo


def test_report_is_saved_and_replaced(repo, tmp_path, capsys):
    target = tmp_path / "report.html"
    target.write_text("old")
    arguments = ["scan", str(repo.path), "--format", "html", "--output", str(target)]
    assert main(arguments) == 0
    saved = target.read_bytes()
    assert saved.startswith(b"<!DOCTYPE html>") and saved.endswith(b"</html>\n")
    assert b"\r" not in saved and SECRET.encode() not in saved
    shown = capsys.readouterr().out
    assert "Found 1 possible secrets and 0 places with risky code or settings. Report saved to" in shown
    assert sorted(p.name for p in tmp_path.iterdir()) == ["repo", "report.html"]


@pytest.mark.parametrize("output_format", ["text", "json"])
def test_other_formats_can_be_saved(repo, tmp_path, output_format):
    target = tmp_path / "report"
    assert main(["scan", str(repo.path), "--format", output_format,
                 "--output", str(target)]) == 0
    assert "GitHub token" in target.read_text(encoding="utf-8")


def test_impossible_output_is_refused_before_the_scan(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("leaktrail.cli.scan", lambda *_: pytest.fail("scanned"))
    for target in (tmp_path, tmp_path / "missing" / "report.html"):
        with pytest.raises(SystemExit) as error:
            main(["scan", "--output", str(target)])
        assert error.value.code == 2
        assert "cannot save the report" in capsys.readouterr().err


def test_a_link_is_never_followed_when_saving(tmp_path):
    precious = tmp_path / "precious.txt"
    precious.write_text("keep")
    link = tmp_path / "report.html"
    try:
        link.symlink_to(precious)
    except OSError:
        pytest.skip("this account cannot create links")
    with pytest.raises(SystemExit):
        main(["scan", "--output", str(link)])
    assert precious.read_text() == "keep"


def link_folder(link, target):
    if os.name == "nt":  # needs no special rights, unlike a symbolic link
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


@pytest.mark.skipif(
    os.name == "nt" and not hasattr(os.path, "isjunction"), reason="needs Python 3.12"
)
def test_a_linked_folder_in_the_repository_is_never_followed(repo, tmp_path, monkeypatch, capsys):
    outside = tmp_path / "outside"
    (outside / "deep").mkdir(parents=True)
    precious = outside / "deep" / "report.html"
    precious.write_text("keep")
    link_folder(repo.path / "reports", outside)
    monkeypatch.chdir(repo.path)
    for target in ("reports/deep/report.html", precious.parent.parent / "../repo/reports/new"):
        with pytest.raises(SystemExit) as error:
            main(["scan", "--output", str(target)])
        assert error.value.code == 2
        assert "contains a linked folder" in capsys.readouterr().err
    assert precious.read_text() == "keep"
    assert not (outside / "new").exists()


@pytest.mark.skipif(
    os.name == "nt" and not hasattr(os.path, "isjunction"), reason="needs Python 3.12"
)
def test_a_linked_folder_of_the_user_still_works(repo, tmp_path):
    (tmp_path / "real").mkdir()
    link_folder(tmp_path / "link", tmp_path / "real")
    assert main(["scan", str(repo.path), "--output", str(tmp_path / "link/report")]) == 0
    assert (tmp_path / "real" / "report").is_file()


def test_failed_save_leaves_no_partial_file(repo, tmp_path, monkeypatch, capsys):
    def fail(*_):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr("leaktrail.cli.os.replace", fail)
    target = tmp_path / "report.html"
    assert main(["scan", str(repo.path), "--output", str(target)]) == 2
    assert "cannot save the report: Permission denied" in capsys.readouterr().err
    assert [p.name for p in tmp_path.iterdir()] == ["repo"]


def test_html_is_not_printed_to_a_terminal(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
    with pytest.raises(SystemExit) as error:
        main(["scan", "--format", "html"])
    assert error.value.code == 2
    assert "--output FILE" in capsys.readouterr().err
