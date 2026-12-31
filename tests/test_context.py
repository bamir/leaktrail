import json
import os
import subprocess

import fakes
import pytest

from leaktrail.cli import main
from leaktrail.detectors import MASK
from leaktrail.history import HistoryError, Repository
from leaktrail.reports import json as json_report
from leaktrail.reports import terminal
from leaktrail.scanner import scan
from sample_repo import SampleRepo

SECRET = "ghp_" + fakes.chars(fakes.ALPHANUMERIC, 36)
OTHER = "ghp_" + fakes.chars(fakes.ALPHANUMERIC, 36, "other")


@pytest.fixture
def repo(tmp_path):
    return SampleRepo(tmp_path / "repo")


def commit(repo, message, author="Test", day=1):
    """Commit as someone, on a day of January 2026 in India's time zone."""
    repo.git("add", "-A")
    date = f"2026-01-{day:02}T10:00:00+05:30"
    subprocess.run(
        ["git", "-C", str(repo.path), "commit", "-q", "--allow-empty", "-m", message],
        env={
            **os.environ,
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": author,
            "GIT_AUTHOR_EMAIL": f"{author.lower()}@example.com",
            "GIT_AUTHOR_DATE": date,
            "GIT_COMMITTER_NAME": "Committer",
            "GIT_COMMITTER_EMAIL": "committer@example.com",
            "GIT_COMMITTER_DATE": date,
        },
        check=True,
        capture_output=True,
    )
    return repo.git("rev-parse", "HEAD")


def only(result):
    assert len(result.findings) == 1
    return result.findings[0]


def test_first_author_date_and_commit(repo):
    commit(repo, "Start", "Zoe")
    repo.write("a.txt", SECRET)
    first = commit(repo, "Add", "Ana", day=2)
    repo.write("a.txt", f"changed\n{SECRET}")
    commit(repo, "Change", "Ben", day=3)
    finding = only(scan(repo.path))
    origin = finding.introduced
    assert (origin.commit, origin.author, origin.email, origin.date, origin.exact) == (
        first, "Ana", "ana@example.com", "2026-01-02T10:00:00+05:30", True,
    )
    assert finding.still_present is True
    assert [(p.line, p.still_present) for p in finding.locations] == [
        (2, True), (1, False),
    ]
    shown = terminal.render(scan(repo.path))
    assert "STILL IN THE CODE" in shown
    assert "added by Ana <ana@example.com> on 2026-01-02 10:00 in commit" in shown
    assert "a.txt:2 (file version" in shown and "and 1 other versions" in shown


def test_deleted_secret_is_history_only(repo):
    repo.write("a.txt", SECRET)
    commit(repo, "Add")
    repo.git("rm", "-q", "a.txt")
    commit(repo, "Remove")
    result = scan(repo.path)
    assert only(result).still_present is False
    assert "history only" in terminal.render(result)


def test_secret_on_another_branch_is_history_only(repo):
    commit(repo, "Start")
    repo.git("checkout", "-q", "-b", "other")
    repo.write("a.txt", SECRET)
    commit(repo, "Add")
    repo.git("checkout", "-q", "main")
    assert only(scan(repo.path)).still_present is False
    repo.git("checkout", "-q", "other")
    assert only(scan(repo.path)).still_present is True


def test_branch_without_commits_has_no_current_files(repo):
    repo.write("a.txt", SECRET)
    commit(repo, "Add")
    repo.git("checkout", "-q", "--orphan", "empty")
    result = scan(repo.path)
    assert only(result).still_present is False
    assert result.context_complete


def test_repeats_become_one_finding_with_every_path(repo):
    repo.write("one.txt", SECRET)
    repo.write("copy/two.txt", SECRET)  # identical content
    repo.write("three.py", f'x = 1\ntoken = "{SECRET}"\n')
    repo.write("different.txt", OTHER)
    commit(repo, "Add")
    findings = scan(repo.path).findings
    places = sorted([sorted((p.path, p.line) for p in f.locations) for f in findings])
    assert places == [
        [("copy/two.txt", 1), ("one.txt", 1), ("three.py", 2)],
        [("different.txt", 1)],
    ]


def test_merged_finding_keeps_the_more_serious_rule(repo):
    value = fakes.chars(fakes.ALPHANUMERIC, 14)
    repo.write("a.py", f'password = "{value}"')
    repo.write("b.py", "postgresql://app:" + value + "@db.internal/app")
    commit(repo, "Add")
    finding = only(scan(repo.path))
    assert finding.rule_id == "password-in-url"
    assert {p.path for p in finding.locations} == {"a.py", "b.py"}


def test_scan_from_a_subfolder_shows_full_paths(repo):
    repo.write("sub/a.txt", SECRET)
    repo.write("b.txt", SECRET + "\n")
    commit(repo, "Add")
    repo.git("config", "diff.relative", "true")
    finding = only(scan(repo.path / "sub"))
    assert {(p.path, p.still_present, bool(p.commit)) for p in finding.locations} == {
        ("sub/a.txt", True, True), ("b.txt", True, True),
    }


def test_secret_added_while_merging(repo):
    commit(repo, "Start")
    repo.git("checkout", "-q", "-b", "other")
    repo.write("b.txt", "b")
    commit(repo, "Other", day=2)
    repo.git("checkout", "-q", "main")
    repo.write("a.txt", "a")
    commit(repo, "Main", day=3)
    repo.git("merge", "-q", "--no-commit", "other")
    repo.write("a.txt", SECRET)
    merge = commit(repo, "Merge", "Mia", day=4)
    assert len(repo.git("rev-parse", "HEAD^@").split()) == 2
    origin = only(scan(repo.path)).introduced
    assert (origin.commit, origin.author) == (merge, "Mia")


def test_parent_comes_first_even_if_its_date_is_later(repo):
    repo.write("a.txt", SECRET)
    first = commit(repo, "Add", "Ana", day=20)
    repo.write("b.txt", SECRET)
    commit(repo, "Copy", "Ben", day=5)
    assert only(scan(repo.path)).introduced.commit == first


def test_secret_in_a_message_before_a_file(repo):
    first = commit(repo, f"Use {SECRET}", "Ana")
    repo.write("a.txt", SECRET)
    commit(repo, "Add", "Ben", day=2)
    finding = only(scan(repo.path))
    assert finding.introduced.commit == first
    assert finding.still_present is True
    assert {p.kind for p in finding.locations} == {"file", "commit message"}


def test_secret_only_in_a_tag_message(repo):
    commit(repo, "Start", "Ana")
    repo.git("tag", "-a", "v1", "-m", SECRET)
    result = scan(repo.path)
    origin = only(result).introduced
    assert (origin.commit, origin.author, origin.date) == (
        None, "Test", "2026-01-01T00:00:00+00:00",
    )
    assert "in a tag message" in terminal.render(result)


def test_tag_without_a_tagger_has_an_unknown_origin(repo):
    head = commit(repo, "Start")
    repo.write("tag", f"object {head}\ntype commit\ntag v0\n\n{SECRET}\n")
    made = repo.git("hash-object", "--literally", "-t", "tag", "-w", "tag")
    repo.git("update-ref", "refs/tags/v0", made)
    result = scan(repo.path)
    assert only(result).introduced is None
    assert "added by: unknown" in terminal.render(result)


def test_messages_of_commits_without_changes_keep_their_order(repo):
    commit(repo, "Start")
    repo.git("checkout", "-q", "-b", "other")
    repo.write("b.txt", "b")
    commit(repo, "Other", day=2)
    repo.git("checkout", "-q", "main")
    repo.write("a.txt", "a")
    commit(repo, "Main", day=3)
    repo.git("merge", "-q", "--no-commit", "other")
    merge = commit(repo, f"Merge {SECRET}", "Mia", day=4)
    empty = commit(repo, f"Empty {OTHER}", "Eli", day=5)
    commit(repo, "Also empty", day=6)
    repo.write("c.txt", f"{SECRET}\n{OTHER}")
    commit(repo, "Files", "Fay", day=7)
    last = commit(repo, "Last " + "ghp_" + fakes.chars(fakes.ALPHANUMERIC, 36, "x"),
                  "Lou", day=8)
    origins = {f.introduced.commit for f in scan(repo.path).findings}
    assert origins == {merge, empty, last}


def test_shallow_clone_does_not_blame_the_oldest_commit(repo, tmp_path):
    repo.write("a.txt", SECRET)
    commit(repo, "Add", "Ana")
    commit(repo, "Unrelated", "Ben", day=2)
    repo.write("b.txt", OTHER)
    commit(repo, "Later", "Cem", day=3)
    clone = tmp_path / "clone"
    repo.git("clone", "-q", "--depth", "2", repo.path.as_uri(), str(clone))
    result = scan(clone)
    origins = {f.locations[0].path: f.introduced for f in result.findings}
    assert (origins["a.txt"].author, origins["a.txt"].exact) == (None, False)
    assert (origins["b.txt"].author, origins["b.txt"].exact) == ("Cem", True)
    shown = terminal.render(result)
    assert "added in or before commit" in shown and "Ben" not in shown


def test_clone_without_old_file_contents_still_has_context(repo, tmp_path):
    repo.write("old.txt", "old")
    commit(repo, "Old")
    repo.git("rm", "-q", "old.txt")
    repo.write("a.txt", SECRET)
    added = commit(repo, "Add", "Ana", day=2)
    repo.git("config", "uploadpack.allowFilter", "true")
    clone = tmp_path / "clone"
    repo.git("clone", "-q", "--filter=blob:none", repo.path.as_uri(), str(clone))
    result = scan(clone)
    assert result.stats.missing == 1
    assert only(result).introduced.commit == added
    assert result.context_complete


def test_damaged_branch_does_not_hide_the_context(repo):
    repo.write("a.txt", SECRET)
    added = commit(repo, "Add", "Ana")
    (repo.path / ".git/refs/heads/broken").write_bytes(b"1" * 40 + b"\n")
    try:
        result = scan(repo.path)
    except HistoryError:
        return  # older versions of git refuse to list this repository at all
    assert result.stats.missing == 1
    assert result.context_complete
    assert only(result).introduced.commit == added


def test_findings_are_kept_when_the_context_cannot_be_read(repo, monkeypatch, capsys):
    def fail(*_):
        raise HistoryError("damaged")

    repo.write("a.txt", SECRET)
    commit(repo, f"Add {SECRET}")
    repo.git("tag", "-a", "v1", "-m", SECRET)  # its tagger is not to blame
    monkeypatch.setattr(Repository, "changes", fail)
    monkeypatch.setattr(Repository, "current_paths", fail)
    result = scan(repo.path)
    finding = only(result)
    assert (finding.still_present, finding.introduced) == (None, None)
    assert not result.context_complete
    assert main(["scan", str(repo.path)]) == 0
    shown = capsys.readouterr().out
    assert "WARNING: git could not read part of the history" in shown
    assert "added by: unknown" in shown


def test_settings_of_the_repository_cannot_run_programs(repo, tmp_path):
    marker = tmp_path / "program-was-run"
    program = tmp_path / "program.sh"
    program.write_bytes(f"#!/bin/sh\ntouch '{marker.as_posix()}'\n".encode())
    program.chmod(0o755)
    repo.write(".gitattributes", "* diff=evil filter=evil\n")
    repo.write("a.txt", SECRET)
    commit(repo, "Add")
    # A commit that claims to be signed, so that git log would check it.
    raw = repo.git("cat-file", "commit", "HEAD")
    header, _, message = raw.partition("\n\n")
    signature = "-----BEGIN PGP SIGNATURE-----\n \n abc\n -----END PGP SIGNATURE-----"
    repo.write("commit", f"{header}\ngpgsig {signature}\n\n{message}\n")
    signed = repo.git("hash-object", "-t", "commit", "-w", "commit")
    repo.git("update-ref", "refs/heads/main", signed)
    path = program.as_posix()
    for name, value in {
        "log.showSignature": "true",
        "gpg.program": path,
        "core.fsmonitor": path,
        "core.pager": path,
        "diff.external": path,
        "diff.evil.command": path,
        "diff.evil.textconv": path,
        "filter.evil.smudge": path,
        "filter.evil.clean": path,
    }.items():
        repo.git("config", name, value)
    result = scan(repo.path)
    assert only(result).introduced.commit == signed
    assert not marker.exists()
    # Prove that the trap works: git log does run the program.
    repo.git("log", "-1")
    assert marker.exists()


def test_author_cannot_control_the_terminal_or_leak_a_secret(repo):
    repo.write("a.txt", SECRET)
    commit(repo, "Add", f"Eve\x1b[2J {OTHER}")
    result = scan(repo.path)
    shown = terminal.render(result) + json_report.render(result)
    assert "\x1b" not in shown
    assert OTHER.lower() not in shown.lower()
    assert MASK in only(result).introduced.author


def test_password_in_an_author_name_is_hidden(repo):
    word = "Tr0ub4" + "dor&3"
    repo.write("a.txt", SECRET)
    commit(repo, "Add", f"password: {word}")
    result = scan(repo.path)
    assert word not in terminal.render(result) + json_report.render(result)


@pytest.mark.parametrize("moment", ["99999999999999999999 +0000", "0 +9999", "x"])
def test_invalid_date_is_unknown(repo, moment):
    repo.write("a.txt", SECRET)
    repo.git("add", "-A")
    tree = repo.git("write-tree")
    repo.write("commit", f"tree {tree}\nauthor A <a@b> {moment}\n"
                         f"committer A <a@b> 0 +0000\n\nAdd\n")
    made = repo.git("hash-object", "--literally", "-t", "commit", "-w", "commit")
    # git update-ref can refuse a damaged commit.
    (repo.path / ".git/refs/heads/main").write_bytes(made.encode() + b"\n")
    result = scan(repo.path)
    assert only(result).introduced.date is None
    assert "an unknown date" in terminal.render(result)


def test_long_lists_of_places_are_shortened(repo):
    for number in range(7):
        repo.write(f"{number}.txt", SECRET)
    commit(repo, "Add")
    result = scan(repo.path)
    assert "and 2 more places" in terminal.render(result)
    assert len(json.loads(json_report.render(result))["findings"][0]["locations"]) == 7


def test_json_output(repo, capsys):
    repo.write("ü\u202e.txt", f"\n{SECRET}")
    added = commit(repo, "Add", "Ana")
    assert main(["scan", str(repo.path), "--format", "json"]) == 0
    output = capsys.readouterr()
    assert output.err == ""
    assert output.out.isascii()
    report = json.loads(output.out)
    assert report["format_version"] == 1
    assert report["scan"] == {
        "files": 1, "messages": 1, "skipped_binary": 0, "skipped_large": 0,
        "missing": 0, "is_shallow": False, "context_complete": True,
        "code_files": 0, "code_complete": True, "baseline_hidden": None, "dependencies": None,
        "dependencies_unpinned": 0, "dependencies_complete": True,
    }
    assert report["code_findings"] == report["dependency_findings"] == []
    [finding] = report["findings"]
    assert finding["fix"]
    assert finding["masked"] == "ghp_" + MASK
    assert finding["introduced"] == {
        "commit": added, "author": "Ana", "email": "ana@example.com",
        "date": "2026-01-01T10:00:00+05:30", "exact": True,
    }
    [place] = finding["locations"]
    assert (place["path"], place["line"], place["commit"], place["still_present"]) == (
        "ü\u202e.txt", 2, added, True,
    )
