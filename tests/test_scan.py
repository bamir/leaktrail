import fakes
import pytest

import sample_repo
from leaktrail.cli import main
from leaktrail.detectors import MASK, generic
from leaktrail.detectors.rules import load_rules
from leaktrail.findings import mask
from leaktrail.reports import terminal
from leaktrail.scanner import scan


RULES = {rule.id: rule for rule in load_rules()}


@pytest.fixture(scope="module")
def sample(tmp_path_factory):
    return sample_repo.build(tmp_path_factory.mktemp("sample") / "repo")


def test_every_planted_secret_is_found_and_nothing_else(sample):
    repo, planted = sample
    result = scan(repo.path)
    found = [(f.rule_id, place.path) for f in result.findings for place in f.locations]
    assert sorted(found) == sorted(planted)
    assert all(f.introduced and f.introduced.commit for f in result.findings)
    for finding in result.findings:
        for place in finding.locations:
            assert place.still_present == place.path.startswith("current/")


@pytest.mark.parametrize("output_format", ["text", "json", "html"])
def test_no_raw_secret_in_any_output(sample, capsys, output_format):
    repo, _ = sample
    assert main(["scan", str(repo.path), "--format", output_format]) == 0
    output = capsys.readouterr()
    shown = output.out + output.err + repr(scan(repo.path))
    secrets = [s for examples in fakes.known_secrets().values() for _, s in examples]
    secrets += [secret for _, _, secret in fakes.generic_secrets()]
    for secret in secrets:
        # Not even a part of it, apart from a public prefix.
        for start in range(len(secret) - 7):
            piece = secret[start : start + 8]
            if len(set(piece)) > 4 and piece.lower() not in _public_text():
                assert piece not in shown


def _public_text():
    # Prefixes that are the same for everyone, and stay visible.
    return " ".join(keyword for rule in RULES.values() for keyword in rule.keywords)


def test_mask():
    long_key = "ghp_" + fakes.chars(fakes.ALPHANUMERIC, 36)
    assert mask(long_key, RULES["github-token"]) == "ghp_" + MASK
    # These formats have no public prefix, so every character is secret.
    for rule_id in ("aws-secret-access-key", "azure-storage-key", "twilio-auth-token",
                    "telegram-bot-token", "private-key", "password-in-url"):
        secret = fakes.known_secrets()[rule_id][0][1]
        assert mask(secret, RULES[rule_id]) == MASK
    assert mask("password-1", generic.RULE) == MASK


def test_secret_in_messages_and_file_name(tmp_path):
    repo = sample_repo.SampleRepo(tmp_path)
    secret = "ghp_" + fakes.chars(fakes.ALPHANUMERIC, 36)
    repo.write(f"{secret}.txt", f"\n\n{secret}\n")
    repo.commit(f"Subject\n\nUse {secret}")
    repo.git("tag", "-a", "v1", "-m", f"Built with {secret}")
    result = scan(tmp_path)
    assert len(result.findings) == 1
    places = result.findings[0].locations
    assert {(place.kind, place.path, place.line) for place in places} == {
        ("file", f"{MASK}.txt", 3),
        ("commit message", "", 3),
        ("tag message", "v1", 1),
    }
    assert secret not in terminal.render(result)


def test_most_severe_findings_come_first(sample):
    severities = [f.severity for f in scan(sample[0].path).findings]
    order = ["critical", "high", "medium", "low"]
    assert severities == sorted(severities, key=order.index)
    assert set(severities) == set(order)


def test_text_from_the_repository_cannot_control_the_terminal():
    assert terminal.escape("a\x1b[2Jb\u202ec\nü") == "a\\x1b[2Jb\\u202ec\\nü"


def test_skipped_and_missing_content_is_reported(tmp_path, capsys):
    repo = sample_repo.SampleRepo(tmp_path / "repo")
    repo.write("large.txt", "x" * 2000)
    repo.write("image.bin", b"\0")
    repo.commit("Add")
    repo.commit("More")
    clone = tmp_path / "clone"
    repo.git("clone", "-q", "--depth", "1", repo.path.as_uri(), str(clone))
    assert main(["scan", str(clone), "--max-file-size", "0.001"]) == 0
    output = capsys.readouterr().out
    assert "Skipped 1 binary files and 1 items above the size limit." in output
    assert "shallow clone" in output


def test_very_small_size_limit_is_at_least_one_byte(tmp_path, capsys):
    repo = sample_repo.SampleRepo(tmp_path)
    repo.write("one-byte.txt", "x")
    repo.commit("Add")
    assert main(["scan", str(tmp_path), "--max-file-size", "0.0000001"]) == 0
    assert "Scanned 1 file versions" in capsys.readouterr().out


def test_scan_of_a_folder_without_git_fails(tmp_path, capsys):
    assert main(["scan", str(tmp_path)]) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert output.err.startswith("leaktrail: ")


@pytest.mark.parametrize("size", ["0", "-1", "nan", "inf", "many"])
def test_invalid_size_is_rejected(size, capsys):
    with pytest.raises(SystemExit) as error:
        main(["scan", "--max-file-size", size])
    assert error.value.code == 2
