import json
import os
import subprocess
import time

import pytest
from examples_malicious import HARMLESS, MALICIOUS, clean

from leaktrail import workers
from leaktrail.cli import main
from leaktrail.detectors import malicious
from leaktrail.history import HistoryError, Repository
from leaktrail.reports import html, terminal
from leaktrail.reports import json as json_report
from leaktrail.scanner import scan
from sample_repo import SampleRepo

# These two are harmless enough to write to a file.
MINER = clean('{"url": "strat~um+tcp://pool.example:3333"}\n')
ADDRESS = clean('const u = "https://webhook~.site/0a1b";\n')


def ids(text, path):
    return [suspicion.rule_id for suspicion in malicious.find(text, path)]


@pytest.mark.parametrize("rule_id, path, code", MALICIOUS)
def test_malicious_code_is_found(rule_id, path, code):
    assert ids(clean(code), path) == [rule_id]


@pytest.mark.parametrize("path, code", HARMLESS, ids=range(len(HARMLESS)))
def test_similar_harmless_code_is_not(path, code):
    assert ids(clean(code), path) == []


def test_every_rule_has_an_example_and_complete_texts():
    rules = malicious.rules()
    assert {rule_id for rule_id, _, _ in MALICIOUS} == set(rules)
    for rule in rules.values():
        assert rule.id.startswith("mal-") and rule.description.endswith(".") and rule.fix


def test_a_line_counts_once():
    line = clean("@ev~al($_PO~ST['a']);")
    assert ids(f"<?php\n{line}{line}\n{line}\n", "x.php") == ["mal-web-shell"] * 2


@pytest.mark.parametrize("path, piece", [
    ("x.php", "<?php "), ("x.php", clean("<?php $a = $_PO~ST['a']; ")), ("x.php", "'a'.'b'."),
    ("x.php", clean("<?php ev~al(base64_~decode(")), ("x.php", "<?php $_GET" + "[a]" * 9),
    ("x.php", "<?php `{$_GET"), ("x.php", "<?php ev~al(" + "@" * 50 + "$_GET"),
    ("x.js", clean("ev~al(at~ob(\n")),
    ("x.js", "eval(((("), ("x.js", "fetch(a).then(Function( axios."), ("x.js", ";" + " " * 200),
    ("x.js", "_0x1a2b "), ("x.js", "JSON.stringify(process.env) "), ("x.js", '"\\x41a"+'),
    ("x.py", "exec(a.b.c."), ("x.sh", "curl http://1.1.1.1 "), ("x.sh", "cu~rl `en~v .ssh/id_ "),
    ("x.sh", "cat /a/b.s~sh/id_ | n~c "), ("x.sh", "mkfifo sh -i /bin/ "),
    ("x.ps1", "powershell -e "), ("x.ps1", "iwr iex "),
])
def test_crafted_text_does_not_hang(path, piece):
    piece = clean(piece)
    started = time.perf_counter()
    malicious.find(piece * (1_000_000 // len(piece)), path)
    assert time.perf_counter() - started < 20


# In a repository


@pytest.fixture
def repo(tmp_path):
    repo = SampleRepo(tmp_path / "repo")
    repo.write("a.txt", "a")
    repo.commit("Start")
    return repo


def commit_as(repo, author, day):
    repo.git("add", "-A")
    date = f"2026-01-{day:02}T10:00:00Z"
    names = {f"GIT_{role}_{what}": value for role in ("AUTHOR", "COMMITTER") for what, value in
             (("NAME", author), ("EMAIL", f"{author.lower()}@example.com"), ("DATE", date))}
    subprocess.run(["git", "-C", str(repo.path), "commit", "-q", "-m", "Change"],
                   env={**os.environ, **names}, check=True, capture_output=True)
    return repo.git("rev-parse", "HEAD")


def only(result):
    assert len(result.malicious_findings) == 1
    return result.malicious_findings[0]


def test_who_added_it_when_and_that_it_is_gone(repo):
    repo.write("config.json", MINER)
    added = commit_as(repo, "Ana", 2)
    repo.write("config.json", "\n" + MINER)
    commit_as(repo, "Ben", 3)
    repo.git("rm", "-q", "config.json")
    commit_as(repo, "Cem", 4)
    result = scan(repo.path)
    finding = only(result)
    assert (finding.rule_id, finding.confidence) == ("mal-crypto-miner", "high")
    assert (finding.introduced.commit, finding.introduced.author) == (added, "Ana")
    assert finding.introduced.date == "2026-01-02T10:00:00+00:00"
    assert (finding.still_present, finding.branches) == (False, ())
    assert sorted(place.line for place in finding.locations) == [1, 2]
    shown = terminal.render(result)
    assert "HIGH  Cryptocurrency miner  history only" in shown
    assert "added by Ana <ana@example.com> on 2026-01-02 10:00" in shown
    assert "Do not run code that looks malicious" in shown
    assert "pool.example" not in shown + json_report.render(result) + html.render(result)


def test_every_branch_is_checked(repo):
    repo.git("checkout", "-q", "-b", "feature/one")
    repo.write("config.json", MINER)
    repo.commit("Add")
    repo.git("branch", "two")
    repo.git("checkout", "-q", "main")
    # A branch of a server, and the name that only points to one
    repo.git("update-ref", "refs/remotes/origin/work", "two")
    repo.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/work")
    # An old version on a tag is history
    repo.git("tag", "v1", "two")
    result = scan(repo.path)
    finding = only(result)
    assert (finding.still_present, finding.branches) == (
        False, ("feature/one", "origin/work", "two"))
    shown = terminal.render(result)
    assert "STILL ON ANOTHER BRANCH" in shown
    assert "in the last commit of: feature/one, origin/work, two" in shown
    assert 'data-status="branch"' in html.render(result)

    repo.git("merge", "-q", "two")
    finding = only(scan(repo.path))
    assert finding.still_present is True and "main" in finding.branches


def test_code_only_reachable_from_a_tag_is_history(repo):
    repo.git("checkout", "-q", "--detach")
    repo.write("config.json", MINER)
    repo.commit("Add")
    repo.git("tag", "v1")
    repo.git("checkout", "-q", "main")
    finding = only(scan(repo.path))
    assert (finding.still_present, finding.branches) == (False, ())


def test_copies_are_one_finding(repo):
    for name in ("a.json", "b/c.json"):
        repo.write(name, MINER)
    repo.write("d.json", "{}\n" + MINER)
    repo.commit("Add")
    assert {place.path for place in only(scan(repo.path)).locations} == {
        "a.json", "b/c.json", "d.json"}


def test_only_uncertain_findings_rank_lower_in_tests(repo):
    repo.write("tests/a.json", MINER)
    repo.write("tests/b.js", ADDRESS)
    repo.commit("Add")
    found = {f.rule_id: (f.severity, f.in_tests) for f in scan(repo.path).malicious_findings}
    assert found == {"mal-crypto-miner": ("high", True), "mal-throwaway-address": ("low", True)}


def test_unreadable_branches_are_not_called_history(repo, monkeypatch):
    def fail(*_):
        raise HistoryError("damaged")

    repo.write("a.json", MINER)
    repo.commit("Add")
    repo.git("rm", "-q", "a.json")
    repo.commit("Remove")
    monkeypatch.setattr(Repository, "branches", fail)
    result = scan(repo.path)
    assert only(result).branches is None and not result.context_complete
    assert "unknown if still in the code" in terminal.render(result)
    assert 'data-status="unknown"' in html.render(result)


def test_json_html_and_exit_code(repo, capsys):
    repo.write("a.json", MINER)
    repo.commit("Add")
    assert main(["scan", str(repo.path), "--format", "json", "--fail-on", "high"]) == 1
    report = json.loads(capsys.readouterr().out)
    [finding] = report["malicious_findings"]
    assert finding["branches"] == ["main"] and finding["still_present"] is True
    assert finding["locations"][0]["path"] == "a.json" and finding["fix"]
    page = html.render(scan(repo.path))
    assert 'data-kind="malicious"' in page and 'value="malicious" checked> Malicious code (1)' in page
    target = repo.path.parent / "report.html"
    assert main(["scan", str(repo.path), "--format", "html", "--output", str(target)]) == 0
    assert "Found 1 signs of malicious code." in capsys.readouterr().out


def test_names_of_branches_cannot_add_html_or_control_the_terminal(repo):
    repo.write("a.json", MINER)
    repo.commit("Add")
    # Windows cannot store this name as a file, but git can list it.
    name = "refs/heads/<script>x\u202e"
    (repo.path / ".git/packed-refs").write_text(
        f"{repo.git('rev-parse', 'HEAD')} {name}\n", "utf-8", newline="\n")
    result = scan(repo.path)
    assert len(only(result).branches) == 2
    assert "<script>x" not in html.render(result)
    assert "\u202e" not in terminal.render(result)


def test_baseline(repo, tmp_path, capsys):
    baseline = tmp_path / "baseline.json"
    repo.write("a.json", MINER)
    repo.commit("Add")
    assert main(["scan", str(repo.path), "--write-baseline", str(baseline)]) == 0
    options = ["scan", str(repo.path), "--baseline", str(baseline), "--fail-on", "low"]
    repo.write("a.json", "{}\n" + MINER)
    repo.commit("Change")
    assert main(options) == 0
    repo.write("b.js", ADDRESS)
    repo.commit("Add another")
    assert main(options) == 1
    # A baseline of the first beta does not have this list.
    old = json.loads(baseline.read_text())
    del old["malicious"]
    baseline.write_text(json.dumps(old))
    capsys.readouterr()
    assert main(options) == 1
    assert "Cryptocurrency miner" in capsys.readouterr().out


def test_baseline_does_not_hide_other_code_of_the_same_kind(repo, tmp_path):
    baseline = tmp_path / "baseline.json"
    options = ["scan", str(repo.path), "--baseline", str(baseline), "--fail-on", "low"]
    # Data that is decoded, on the same line and on the next one
    for number, gap in enumerate(("", "\n" + " " * 4)):
        code = clean("const a = ev~al(at~ob(") + gap + "'{}'))\n"
        repo.write(f"{number}.js", code.format(f"b25l{number}"))
        repo.commit("Add")
        main(["scan", str(repo.path), "--write-baseline", str(baseline)])
        assert main(options) == 0
        repo.write(f"{number}.js", code.format(f"dHdv{number}"))
        repo.commit("Change")
        assert main(options) == 1
    # A scrambled file is one finding, but is shown again after a change.
    code = clean("var _~0x1a2b = 1;" + "_~0x1a2b();" * 20)
    repo.write("s.js", code)
    repo.commit("Add")
    main(["scan", str(repo.path), "--write-baseline", str(baseline)])
    assert main(options) == 0
    repo.write("s.js", code + "more();")
    repo.commit("Change")
    assert main(options) == 1


def test_a_copy_in_a_document_is_not_malicious_code(repo):
    main_branch = repo.git("branch", "--show-current").strip()
    repo.git("checkout", "-q", "-b", "notes")
    repo.write("copy.txt", ADDRESS)
    commit_as(repo, "Ana", 2)
    repo.git("checkout", "-q", main_branch)
    repo.write("a.js", ADDRESS)
    repo.write("copy.txt", ADDRESS)
    added = commit_as(repo, "Ben", 3)
    finding = only(scan(repo.path))
    assert finding.branches == (main_branch,)
    assert [place.path for place in finding.locations] == ["a.js"]
    assert finding.introduced.commit == added


def test_more_code_on_the_same_line_is_new():
    def same(text):
        return [suspicion.same for suspicion in malicious.find(clean(text), "x.js")]

    one, two = "ev~al(at~ob('b25l'));", "ev~al(at~ob('dHdv'));"
    assert same(one) != same(two)
    assert same(one) != same(one + two)
    assert same("a(); " + one + " b();") == same(one)
    assert same("ev~al(at~ob(\n'a' +\n'b'));") != same("ev~al(at~ob(\n'a' +\n'c'));")


def test_guidance_about_secrets_comes_after_the_malicious_code(repo):
    repo.write("a.json", MINER)
    repo.commit("Add")
    page = html.render(scan(repo.path))
    assert page.index('id="malicious-1"') < page.index("No secrets were found")


def test_several_processes_find_the_same(repo, monkeypatch):
    for number in range(20):
        repo.write(f"{number}.json", f"{number}\n{MINER}")
    repo.commit("Add")
    alone = scan(repo.path)
    monkeypatch.setattr(workers, "_ALONE", 100)
    monkeypatch.setattr(workers, "_BATCH", 300)
    assert scan(repo.path, processes=2) == alone
    assert len(only(alone).locations) == 20
