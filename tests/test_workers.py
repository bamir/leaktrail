"""A large repository is checked by several processes. The result must be the same."""

import fakes
import pytest

from leaktrail import workers
from leaktrail.detectors import generic
from leaktrail.history import HistoryError
from leaktrail.scanner import scan
from sample_repo import build

RISKY = "<?php\n$rows = mysqli_query($db, \"SELECT * FROM t WHERE a = '$_GET[a]'\");\n"


@pytest.fixture(scope="module")
def repo(tmp_path_factory):
    repo, _ = build(tmp_path_factory.mktemp("workers") / "repo")
    repo.write("a.php", RISKY)
    repo.write("deep.php", "<?php " + "(" * 5000)
    repo.commit("Add code")
    return repo


def test_several_processes_find_the_same(repo, monkeypatch):
    alone = scan(repo.path)
    monkeypatch.setattr(workers, "_ALONE", 500)
    monkeypatch.setattr(workers, "_BATCH", 300)
    together = scan(repo.path, processes=2)
    assert together == alone
    assert together.code_findings and not together.code_complete


def test_no_raw_secret_leaves_a_process():
    secret = "ghp_" + fakes.chars(fakes.ALPHANUMERIC, 36)
    item = workers.Item("file", "a" * 40, "a.py", f"\nkey = '{secret}'\n")
    [(_, checked)] = workers.check_all(workers.Detector(), b"key", [(item, None)], 1)
    assert checked.found[0].line == 2
    assert secret[4:] not in repr(checked)


def _stop(*_):
    import os
    os._exit(1)


def test_a_process_that_stops_is_an_error_and_not_an_empty_result(repo, monkeypatch):
    monkeypatch.setattr(workers, "_ALONE", 0)
    monkeypatch.setattr(workers, "_start", _stop)
    with pytest.raises(HistoryError, match="stopped unexpectedly"):
        scan(repo.path, processes=2)


@pytest.mark.parametrize("text", [
    'password = "abc123!x"', "my_api-key: 'abcdef123456'", 'x["authkey"] = "abcdef123456"',
    "MASTERKEY=abcdef123456\nPwd=abc123!x\n", 'c = "Server=a; Password=abc123!x;"',
    '"pwd=abc123!x"', "tokens_secret_password = 'abc123!x'", "monkey = 'abcdef123456'",
    "passwordpassword='abc123!x' secret:'abcdef123456'", "PASSPHRASE = `abc123!x`",
    "İpassword = 'abc123!x'", "", "x --db-password=abc123!x DB_PASS=abc123!x bypass=abc123!x",
    "?consumer_key=abcdef123456&pw=abc123!x", "Bearer " + "abcdef123456" * 3,
])
def test_trying_only_at_names_finds_the_same(text, monkeypatch):
    quick = [list(spans) for _, spans in generic.find(text, "a.env")]
    apply = generic._apply
    monkeypatch.setattr(generic, "_apply", lambda pattern, text, _, *more: apply(pattern, text, None, *more))
    assert quick == [list(spans) for _, spans in generic.find(text, "a.env")]
