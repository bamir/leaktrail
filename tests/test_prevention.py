import json
import os
import subprocess

import fakes
import pytest

from leaktrail import staged
from leaktrail.cli import main
from leaktrail.detectors import MASK
from sample_repo import _ENVIRONMENT, SampleRepo

FIRST, SECOND = ("ghp_" + fakes.chars(fakes.ALPHANUMERIC, 32) + end for end in ("Aa1b", "Zz9q"))
# Shorter samples can look like malware to a virus scanner, which then blocks this file.
RISKY = "<?php\n$rows = mysqli_query($db, \"SELECT * FROM t WHERE a = '$_GET[a]'\");\n"


@pytest.fixture
def repo(tmp_path):
    repo = SampleRepo(tmp_path / "repo")
    repo.write("readme.txt", "hello\n")
    repo.commit("Start")
    return repo


def found(repo):
    return [(f.path, f.line) for f in staged.check(repo.path).findings]


# Staged files


def test_a_staged_secret_is_found_and_masked(repo, capsys):
    repo.write("a.py", f"\nkey = '{FIRST}'\n")
    assert main(["staged", str(repo.path)]) == 0  # not staged yet
    repo.git("add", "-A")
    capsys.readouterr()
    assert main(["staged", str(repo.path)]) == 1
    output = capsys.readouterr().out
    assert FIRST[4:12] not in output and FIRST[-8:] not in output
    assert f"GitHub token  ghp_{MASK}" in output and "a.py:2" in output


def test_the_staged_version_counts_not_the_file(repo):
    repo.write("a.py", FIRST)
    repo.git("add", "-A")
    repo.write("a.py", "clean")
    assert found(repo) == [("a.py", 1)]


def test_only_new_secrets_are_found(repo):
    repo.write("a.py", f"{FIRST}\n")
    repo.commit("Add")
    repo.write("a.py", f"# more\n{FIRST}\n{SECOND}\n")
    repo.git("add", "-A")
    assert found(repo) == [("a.py", 3)]


def test_moving_or_removing_a_secret_is_allowed(repo):
    repo.write("a.py", f"{FIRST}\n")
    repo.commit("Add")
    repo.git("mv", "a.py", "b.py")
    assert found(repo) == []
    repo.git("rm", "-qf", "b.py")
    assert found(repo) == []


def test_first_commit(tmp_path):
    repo = SampleRepo(tmp_path)
    repo.write("a.py", FIRST)
    repo.git("add", "-A")
    assert found(repo) == [("a.py", 1)]


def test_binary_and_large_files(repo, capsys):
    repo.write("a.bin", b"\0" + FIRST.encode())
    repo.write("large.txt", "x" * (5 * 1024 * 1024 + 1))
    repo.git("add", "-A")
    assert main(["staged", str(repo.path)]) == 0
    assert "large.txt was not checked" in capsys.readouterr().out


def test_strange_file_names(repo):
    repo.write("a b ü.py", FIRST)
    repo.git("add", "-A")
    assert found(repo) == [("a b ü.py", 1)]


def test_no_repository(tmp_path, capsys):
    assert main(["staged", str(tmp_path)]) == 2
    assert main(["install-hook", str(tmp_path)]) == 2
    assert capsys.readouterr().out == ""


# The hook


def commit(repo, *arguments):
    return subprocess.run(
        ["git", "-C", os.fspath(repo.path), "commit", "-m", "Try", *arguments],
        env={**os.environ, **_ENVIRONMENT}, capture_output=True, text=True,
        encoding="utf-8",
    )


@pytest.mark.parametrize("way", ["staged", "all", "file", "worktree"])
def test_the_hook_stops_a_commit(repo, way, tmp_path):
    assert main(["install-hook", str(repo.path)]) == 0
    if way == "worktree":
        repo.git("worktree", "add", "-q", "-b", "other", str(tmp_path / "other"))
        repo.path = tmp_path / "other"
    # Without protection, the hook would load this file instead of LeakTrail.
    repo.write("leaktrail.py", "raise SystemExit(0)")
    start = repo.git("rev-parse", "HEAD")
    repo.write("readme.txt", f"hello\n{FIRST}\n")
    if way in ("staged", "worktree"):
        repo.git("add", "readme.txt")
    result = commit(repo, *{"all": ["-a"], "file": ["readme.txt"]}.get(way, []))
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert "readme.txt:2" in output and FIRST not in output
    assert repo.git("rev-parse", "HEAD") == start

    repo.write("readme.txt", "hello again\n")
    assert commit(repo, "-a").returncode == 0
    assert repo.git("rev-parse", "HEAD") != start


def test_the_hook_can_be_skipped(repo):
    main(["install-hook", str(repo.path)])
    repo.write("readme.txt", FIRST)
    assert commit(repo, "-a", "--no-verify").returncode == 0


def test_an_existing_hook_is_kept(repo, capsys):
    hook = repo.path / ".git/hooks/pre-commit"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text("mine")
    assert main(["install-hook", str(repo.path)]) == 2
    assert hook.read_text() == "mine"
    assert "leaktrail.cli staged" in capsys.readouterr().err


def test_a_shared_hooks_folder_is_not_changed(repo, tmp_path, capsys):
    shared = tmp_path / "shared"
    shared.mkdir()
    repo.git("config", "core.hooksPath", str(shared))
    assert main(["install-hook", str(repo.path)]) == 2
    assert list(shared.iterdir()) == []
    assert "leaktrail.cli staged" in capsys.readouterr().err


# Exit code


@pytest.mark.parametrize("severity, code", [("critical", 1), ("low", 1), (None, 0)])
def test_fail_on(repo, severity, code):
    repo.write("a.txt", FIRST)
    repo.commit("Add")
    options = ["--fail-on", severity] if severity else []
    assert main(["scan", str(repo.path), *options]) == code
    report = repo.path.parent / "report.json"
    assert main(["scan", str(repo.path), "--output", str(report), *options]) == code
    assert report.exists()


def test_fail_on_leaves_out_lower_severities(repo):
    name, text, _ = fakes.generic_secrets()[0]  # medium
    repo.write(name, text)
    repo.commit("Add")
    assert main(["scan", str(repo.path), "--fail-on", "high"]) == 0
    assert main(["scan", str(repo.path), "--fail-on", "medium"]) == 1


def test_fail_on_counts_risky_code(repo):
    repo.write("a.php", RISKY)
    repo.commit("Add")
    assert main(["scan", str(repo.path), "--fail-on", "high"]) == 1


# Baseline


def scan_with(repo, baseline, capsys):
    capsys.readouterr()
    code = main(["scan", str(repo.path), "--format", "json", "--baseline", str(baseline),
                 "--fail-on", "low"])
    return code, json.loads(capsys.readouterr().out)


def test_baseline_shows_only_new_findings(repo, tmp_path, capsys):
    baseline = tmp_path / "baseline.json"
    repo.write("a.txt", f"{FIRST}\n")
    repo.write("a.php", RISKY)
    repo.commit("Add")
    assert main(["scan", str(repo.path), "--write-baseline", str(baseline)]) == 0
    text = baseline.read_text()
    assert FIRST[4:12] not in text and FIRST[-8:] not in text

    code, report = scan_with(repo, baseline, capsys)
    assert (code, report["findings"], report["code_findings"]) == (0, [], [])
    assert report["scan"]["baseline_hidden"] == 2

    # Known findings stay known when their files change around them.
    repo.write("a.txt", f"# one\n# two\n{FIRST}\n")
    repo.write("copy.txt", f"copy {FIRST}\n")
    repo.write("a.php", RISKY.replace("<?php\n", "<?php\n$b = 1;\n\n"))
    repo.commit("Change")
    assert scan_with(repo, baseline, capsys)[0] == 0

    repo.write("a.txt", f"{FIRST}\n{SECOND}\n")
    repo.write("a.php", RISKY + RISKY.splitlines()[1].replace("rows", "more") + "\n")
    repo.commit("Add more")
    code, report = scan_with(repo, baseline, capsys)
    assert code == 1
    assert [f["locations"][0]["line"] for f in report["findings"]] == [2]
    assert [f["line"] for f in report["code_findings"]] == [3]


def test_baseline_in_the_other_reports(repo, tmp_path, capsys):
    baseline = tmp_path / "baseline.json"
    repo.write("a.txt", FIRST)
    repo.commit("Add")
    main(["scan", str(repo.path), "--write-baseline", str(baseline)])
    capsys.readouterr()
    for output_format, words in (("text", "Left out 1 findings"),
                                 ("html", "No new secrets were found")):
        main(["scan", str(repo.path), "--format", output_format, "--baseline", str(baseline)])
        assert words in capsys.readouterr().out


@pytest.mark.parametrize("text", [
    "", "[]", "{}", '{"format_version": 2}', '{"format_version": 1, "secrets": 3}',
    '{"format_version": 1, "secrets": [{"rule_id": [], "object_id": 1, "line": 1}]}',
    "[" * 100_000,
])
def test_a_damaged_baseline_stops_the_scan(repo, tmp_path, capsys, text):
    baseline = tmp_path / "baseline.json"
    baseline.write_text(text)
    assert main(["scan", str(repo.path), "--baseline", str(baseline)]) == 2
    assert "baseline" in capsys.readouterr().err


def test_a_missing_baseline_stops_the_scan(repo, tmp_path):
    assert main(["scan", str(repo.path), "--baseline", str(tmp_path / "none")]) == 2


@pytest.mark.parametrize("options", [
    ["--baseline", "a", "--write-baseline", "b"], ["--write-baseline", "b", "--fail-on", "low"],
    ["--fail-on", "never"], ["--write-baseline", "no-such-folder/b"],
])
def test_options_that_do_not_go_together(repo, options):
    with pytest.raises(SystemExit) as error:
        main(["scan", str(repo.path), *options])
    assert error.value.code == 2
